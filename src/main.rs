mod config;
mod filter;
mod mailer;
mod mcp_client;
mod vault;

use anyhow::Result;
use chrono::Utc;
use config::Config;
use tokio_cron_scheduler::{Job, JobScheduler};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    // Solo carga configuración no sensible si existe un archivo de entorno local
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    info!(
        schedule = %config.cron_schedule,
        timezone = %config.cron_timezone,
        threshold_days = config.disconnected_days_threshold,
        mcp_url = %config.mcp.url,
        vault_addr = %config.vault.addr,
        "Iniciando agente reporteador de Wazuh (modo zero-secrets-on-disk)"
    );

    if config.run_on_startup {
        info!("RUN_ON_STARTUP=true: ejecutando reporte inicial...");
        if let Err(err) = run_report_cycle(&config).await {
            error!(error = ?err, "Falló la ejecución inicial del reporte");
        }
    }

    let scheduler = JobScheduler::new().await?;
    let job_config = config.clone();
    let job = Job::new_async_tz(
        config.cron_schedule.as_str(),
        config.cron_timezone,
        move |_uuid, _lock| {
            let cfg = job_config.clone();
            Box::pin(async move {
                if let Err(err) = run_report_cycle(&cfg).await {
                    error!(error = ?err, "Error en el ciclo programado del reporte");
                }
            })
        },
    )?;

    scheduler.add(job).await?;
    scheduler.start().await?;
    info!("Scheduler activo. Esperando señal de salida (Ctrl+C)...");

    tokio::signal::ctrl_c().await?;
    info!("Señal recibida, cerrando agente reporteador...");
    Ok(())
}

async fn run_report_cycle(config: &Config) -> Result<()> {
    // Obtiene credenciales frescas desde Vault en cada ciclo (soporta rotación sin reinicio)
    let secrets = vault::fetch_secrets_from_vault(&config.vault).await?;
    let agents = mcp_client::fetch_wazuh_agents(&config.mcp).await?;
    let disconnected =
        filter::filter_disconnected_agents(agents, Utc::now(), config.disconnected_days_threshold);

    info!(
        total_match = disconnected.len(),
        threshold_days = config.disconnected_days_threshold,
        "Evaluación de agentes completada"
    );

    mailer::send_report_email(
        &config.smtp,
        &secrets,
        &disconnected,
        config.disconnected_days_threshold,
    )
    .await?;

    Ok(())
}
