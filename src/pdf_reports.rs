//! Envío diario de los PDFs de los reportes programados del Wazuh Dashboard.
//!
//! El MCP lista los reportes que el scheduler del Dashboard generó hoy (opcionalmente solo de
//! algunos dashboards) y entrega cada PDF; aquí solo se piden y se envían en un correo a SMTP_TO.

use crate::config::Config;
use crate::mailer::{self, FailedJob};
use crate::mcp_client::{self, PdfQuery, ReportPdf};
use crate::vault;
use anyhow::Result;
use chrono::{NaiveDate, Utc};
use tracing::{error, info, warn};

/// Búsqueda del día actual en la zona horaria del servicio.
fn todays_query(config: &Config) -> PdfQuery {
    PdfQuery {
        date: Utc::now().with_timezone(&config.cron_timezone).date_naive(),
        timezone: config.cron_timezone,
        dashboards: config.pdf_reports.dashboards.clone(),
    }
}

/// Ciclo programado: Vault → MCP (lista + PDFs) → correo a SMTP_TO.
/// Si el MCP falla se envía un aviso de fallo. Si algún PDF no se pudo descargar, el correo lo
/// indica y el ciclo termina con error para que quede en el log.
pub async fn run_pdf_cycle(config: &Config) -> Result<()> {
    // Sin las credenciales SMTP de Vault no es posible avisar por correo: ese fallo solo queda en el log.
    let secrets = vault::fetch_secrets_from_vault(&config.vault).await?;
    let query = todays_query(config);

    let batch = match mcp_client::fetch_scheduled_pdfs(
        &config.mcp,
        &query,
        config.pdf_reports.timeout_secs,
    )
    .await
    {
        Ok(batch) => batch,
        Err(err) => {
            if let Err(mail_err) = mailer::send_failure_email(
                &config.smtp,
                &config.smtp.to,
                &secrets,
                config.cron_timezone,
                FailedJob::PdfReports,
                &err,
            )
            .await
            {
                error!(error = ?mail_err, "Tampoco se pudo enviar el aviso de reporte fallido");
            }
            return Err(err);
        }
    };

    if batch.found.is_empty() {
        warn!(fecha = %query.date, "No se encontraron reportes PDF programados generados hoy");
    }
    mailer::send_pdf_reports_email(
        &config.smtp,
        &config.smtp.to,
        &secrets,
        config.cron_timezone,
        query.date,
        &batch,
    )
    .await?;

    anyhow::ensure!(
        batch.failed.is_empty(),
        "{} de {} PDFs no se pudieron descargar (se informó en el correo)",
        batch.failed.len(),
        batch.found.len()
    );
    Ok(())
}

/// Consulta y genera los PDFs del día (o de `date`) a través del MCP y muestra el resumen,
/// sin Vault ni correo.
pub async fn run_pdf_dry_run(config: &Config, date: Option<NaiveDate>) -> Result<()> {
    let mut query = todays_query(config);
    if let Some(date) = date {
        query.date = date;
    }
    warn!(
        mcp_url = %config.mcp.url,
        dashboards = ?config.pdf_reports.dashboards,
        fecha = %query.date,
        "MODO PDF DRY-RUN (--pdf-dry-run): se buscan y generan los PDFs pero NO se envía correo"
    );
    let batch =
        mcp_client::fetch_scheduled_pdfs(&config.mcp, &query, config.pdf_reports.timeout_secs)
            .await?;

    let part: Vec<&ReportPdf> = batch.pdfs.iter().collect();
    println!(
        "{}",
        mailer::build_pdf_plain_body(query.date, &batch, &part, None, config.cron_timezone)
    );
    info!(
        encontrados = batch.found.len(),
        descargados = batch.pdfs.len(),
        fallidos = batch.failed.len(),
        "PDF dry-run completado"
    );
    Ok(())
}
