mod config;
mod filter;
mod mailer;
mod mcp_client;
mod mcp_response;
mod sample;
mod vault;

use anyhow::Result;
use chrono::Utc;
use config::Config;
use filter::DisconnectedAgentReportItem;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_cron_scheduler::{Job, JobScheduler};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// Modo de ejecución seleccionado por argumento de línea de comandos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Servicio programado por cron (comportamiento normal).
    Service,
    /// Envía una sola vez un correo [PRUEBA] con agentes ficticios (valida Vault + SMTP + formato).
    TestEmail,
    /// Consulta el MCP real una vez y muestra el reporte en el log sin enviar correo.
    DryRun,
    /// Ejecuta una vez el ciclo real completo (Vault + MCP + correo a SMTP_TO) y termina.
    RunOnce,
}

const USAGE: &str =
    "Uso: wazuh-disconnected-reporter [--run-once | --test-email | --dry-run | --help]
  (sin argumentos)  Servicio programado por cron (CRON_SCHEDULE).
  --run-once        Ejecuta una vez el reporte real (MCP + correo a SMTP_TO) y termina.
  --test-email      Envía una vez un correo [PRUEBA] con datos ficticios a SMTP_TEST_TO
                    (o SMTP_TO si no está definido) y termina. No consulta el MCP.
  --dry-run         Consulta una vez el MCP real, filtra y muestra el reporte en el log
                    sin enviar correo ni consultar Vault, y termina.";

fn parse_mode() -> Result<Option<Mode>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(Some(Mode::Service)),
        [a] if a == "--test-email" => Ok(Some(Mode::TestEmail)),
        [a] if a == "--dry-run" => Ok(Some(Mode::DryRun)),
        [a] if a == "--run-once" => Ok(Some(Mode::RunOnce)),
        [a] if a == "--help" || a == "-h" => {
            println!("{USAGE}");
            Ok(None)
        }
        _ => anyhow::bail!("Argumentos no reconocidos: {args:?}\n{USAGE}"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let Some(mode) = parse_mode()? else {
        return Ok(());
    };

    // Solo carga configuración no sensible si existe un archivo de entorno local
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;

    match mode {
        Mode::TestEmail => return run_test_email(&config).await,
        Mode::DryRun => return run_dry_run(&config).await,
        Mode::RunOnce => {
            info!("Ejecución manual (--run-once): reporte real a SMTP_TO");
            return run_report_cycle(&config).await;
        }
        Mode::Service => {}
    }

    info!(
        schedule = %config.cron_schedule,
        timezone = %config.cron_timezone,
        threshold_days = config.disconnected_days_threshold,
        mcp_url = %config.mcp.url,
        vault_addr = %config.vault.addr,
        "Iniciando agente reporteador de Wazuh (modo zero-secrets-on-disk)"
    );

    // Un solo ciclo a la vez; al apagar se espera a que termine el que esté en curso.
    let cycle_lock = Arc::new(Mutex::new(()));

    if config.run_on_startup {
        info!("RUN_ON_STARTUP=true: ejecutando reporte inicial...");
        let _guard = cycle_lock.lock().await;
        if let Err(err) = run_report_cycle(&config).await {
            error!(error = ?err, "Falló la ejecución inicial del reporte");
        }
    }

    let scheduler = JobScheduler::new().await?;
    let job_config = config.clone();
    let job_lock = Arc::clone(&cycle_lock);
    let job = Job::new_async_tz(
        config.cron_schedule.as_str(),
        config.cron_timezone,
        move |_uuid, _lock| {
            let cfg = job_config.clone();
            let lock = Arc::clone(&job_lock);
            Box::pin(async move {
                let _guard = lock.lock().await;
                if let Err(err) = run_report_cycle(&cfg).await {
                    error!(error = ?err, "Error en el ciclo programado del reporte");
                }
            })
        },
    )?;

    scheduler.add(job).await?;
    scheduler.start().await?;
    info!("Scheduler activo. Esperando señal de apagado (SIGTERM / Ctrl+C)...");

    wait_for_shutdown().await?;
    info!("Señal de apagado recibida; esperando a que termine el ciclo en curso...");
    let _guard = cycle_lock.lock().await;
    info!("Agente reporteador detenido");
    Ok(())
}

/// Espera Ctrl+C o SIGTERM (`docker stop`). El binario es el PID 1 del contenedor: sin este
/// manejador, SIGTERM se ignora y Docker termina matando el proceso aunque esté enviando un correo.
async fn wait_for_shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

/// Equipos que cumplen el umbral, listos para el reporte.
struct Evaluation {
    items: Vec<DisconnectedAgentReportItem>,
    /// `Some(límite)` si el MCP entregó el máximo de agentes pedido (reporte posiblemente incompleto).
    truncated_at: Option<u32>,
}

/// Consulta el MCP y filtra los equipos con >= DISCONNECTED_DAYS_THRESHOLD días desconectados.
async fn evaluate_agents(config: &Config) -> Result<Evaluation> {
    let agents = mcp_client::fetch_wazuh_agents(&config.mcp).await?;
    let received = agents.len();

    let limit = mcp_client::AGENTS_LIMIT;
    let truncated_at = (received >= limit as usize).then_some(limit);
    if truncated_at.is_some() {
        warn!(
            recibidos = received,
            limite = limit,
            "El MCP devolvió el máximo de agentes; el reporte puede estar incompleto"
        );
    }

    let items =
        filter::filter_disconnected_agents(agents, Utc::now(), config.disconnected_days_threshold);
    info!(
        agentes_recibidos = received,
        total_match = items.len(),
        threshold_days = config.disconnected_days_threshold,
        "Evaluación de agentes completada"
    );
    Ok(Evaluation {
        items,
        truncated_at,
    })
}

/// Reporte real (no de prueba) con la configuración actual.
fn report<'a>(
    config: &Config,
    items: &'a [DisconnectedAgentReportItem],
    truncated_at: Option<u32>,
) -> mailer::Report<'a> {
    mailer::Report {
        items,
        threshold_days: config.disconnected_days_threshold,
        timezone: config.cron_timezone,
        test_mode: false,
        truncated_at,
    }
}

async fn run_report_cycle(config: &Config) -> Result<()> {
    // Obtiene credenciales frescas desde Vault en cada ciclo (soporta rotación sin reinicio).
    // Si Vault falla no hay credenciales SMTP para avisar por correo: ese fallo solo queda en el log.
    let secrets = vault::fetch_secrets_from_vault(&config.vault).await?;

    let evaluation = match evaluate_agents(config).await {
        Ok(evaluation) => evaluation,
        Err(err) => {
            if let Err(mail_err) = mailer::send_failure_email(
                &config.smtp,
                &config.smtp.to,
                &secrets,
                config.cron_timezone,
                &err,
            )
            .await
            {
                error!(error = ?mail_err, "Tampoco se pudo enviar el aviso de reporte fallido");
            }
            return Err(err);
        }
    };

    let report = report(config, &evaluation.items, evaluation.truncated_at);
    mailer::send_report_email(&config.smtp, &config.smtp.to, &secrets, &report).await
}

/// Envía un correo [PRUEBA] con agentes ficticios pasados por el mismo filtro que producción.
async fn run_test_email(config: &Config) -> Result<()> {
    let recipients = config.smtp.test_recipients();
    warn!(
        recipients = ?recipients,
        "MODO PRUEBA (--test-email): se enviará un correo con datos FICTICIOS; no se consulta el MCP"
    );

    let secrets = vault::fetch_secrets_from_vault(&config.vault).await?;
    let now = Utc::now();
    let items = filter::filter_disconnected_agents(
        sample::sample_agents(now),
        now,
        config.disconnected_days_threshold,
    );

    let report = mailer::Report {
        test_mode: true,
        ..report(config, &items, None)
    };
    mailer::send_report_email(&config.smtp, recipients, &secrets, &report).await?;

    info!(
        count = items.len(),
        "Correo de prueba enviado. Fin del modo prueba."
    );
    Ok(())
}

/// Consulta el MCP real y muestra el reporte en el log, sin Vault ni SMTP.
async fn run_dry_run(config: &Config) -> Result<()> {
    warn!(
        mcp_url = %config.mcp.url,
        "MODO DRY-RUN (--dry-run): se consulta el MCP real pero NO se envía correo"
    );

    let evaluation = evaluate_agents(config).await?;
    let report = report(config, &evaluation.items, evaluation.truncated_at);
    println!("{}", mailer::build_plain_body(&report));
    info!("Dry-run completado");
    Ok(())
}
