use crate::config::SmtpConfig;
use crate::filter::DisconnectedAgentReportItem;
use crate::mcp_client::{PdfBatch, ReportPdf};
use crate::vault::AppSecrets;
use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::Tz;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Attachment, Mailbox, MultiPart, SinglePart, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tracing::info;

/// Máximo de bytes de PDF por correo. Gmail limita el mensaje completo a 25 MB y los adjuntos
/// crecen ~37 % al codificarse en base64, así que se deja margen.
pub const MAX_ATTACHMENT_BYTES_PER_EMAIL: usize = 17 * 1024 * 1024;

/// Trabajo programado al que se refiere un aviso de fallo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedJob {
    /// Reporte diario de equipos desconectados.
    DisconnectedAgents,
    /// Envío de los PDFs de los reportes programados del Dashboard.
    PdfReports,
}

impl FailedJob {
    fn subject(self) -> &'static str {
        match self {
            Self::DisconnectedAgents => "Reporte diario",
            Self::PdfReports => "Reportes PDF programados",
        }
    }

    fn what_failed(self) -> &'static str {
        match self {
            Self::DisconnectedAgents => "no se pudo obtener la lista de equipos",
            Self::PdfReports => "no se pudieron obtener los reportes PDF",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::DisconnectedAgents => {
                "El reporte diario de equipos desconectados no se pudo generar."
            }
            Self::PdfReports => {
                "El envío diario de los reportes PDF programados no se pudo completar."
            }
        }
    }

    fn rerun(self) -> &'static str {
        match self {
            Self::DisconnectedAgents => {
                "bash scripts/desplegar.sh run-once (docs/OPERACION.md, sección 9.2)"
            }
            Self::PdfReports => {
                "bash scripts/desplegar.sh pdf-run-once (docs/OPERACION.md, sección 9.2)"
            }
        }
    }
}

/// Archivo adjunto de un correo.
struct MailAttachment<'a> {
    filename: &'a str,
    bytes: &'a [u8],
}

const TEST_NOTICE_PLAIN: &str =
    "*** CORREO DE PRUEBA: los equipos listados son FICTICIOS. No requiere acción. ***\n\n";
const TEST_NOTICE_HTML: &str = "<p style=\"background:#fff3cd;border:1px solid #e0a800;padding:8px;font-family:sans-serif;\"><strong>CORREO DE PRUEBA:</strong> los equipos listados son ficticios. No requiere acción.</p>";

/// Contenido de un reporte diario.
pub struct Report<'a> {
    pub items: &'a [DisconnectedAgentReportItem],
    pub threshold_days: i64,
    /// Zona horaria en que se muestran las fechas del correo (CRON_TIMEZONE).
    pub timezone: Tz,
    /// Antepone `[PRUEBA]` al asunto y un aviso de datos ficticios.
    pub test_mode: bool,
    /// `Some(limite)` si el MCP devolvió el máximo de agentes pedido: el reporte puede estar incompleto.
    pub truncated_at: Option<u32>,
}

/// Envía el reporte diario de equipos desconectados.
pub async fn send_report_email(
    smtp: &SmtpConfig,
    recipients: &[String],
    secrets: &AppSecrets,
    report: &Report<'_>,
) -> Result<()> {
    let prefix = if report.test_mode { "[PRUEBA] " } else { "" };
    let subject = format!(
        "{prefix}[Wazuh] Reporte diario ({}): {} equipo(s) con >= {} días desconectados",
        local_date(report.timezone),
        report.items.len(),
        report.threshold_days
    );

    let mut plain_body = build_plain_body(report);
    let mut html_body = build_html_body(report);
    if report.test_mode {
        plain_body.insert_str(0, TEST_NOTICE_PLAIN);
        html_body.insert_str(0, TEST_NOTICE_HTML);
    }

    deliver(
        smtp,
        recipients,
        secrets,
        subject,
        plain_body,
        html_body,
        &[],
    )
    .await?;
    info!(
        recipients = ?recipients,
        count = report.items.len(),
        test_mode = report.test_mode,
        "Reporte SMTP enviado correctamente"
    );
    Ok(())
}

/// Avisa por correo que el reporte del día no se pudo generar, con la causa.
pub async fn send_failure_email(
    smtp: &SmtpConfig,
    recipients: &[String],
    secrets: &AppSecrets,
    timezone: Tz,
    job: FailedJob,
    cause: &anyhow::Error,
) -> Result<()> {
    let subject = format!(
        "[Wazuh] {} ({}): FALLÓ, {}",
        job.subject(),
        local_date(timezone),
        job.what_failed()
    );
    let plain_body = build_failure_body(job, cause);
    let html_body = format!(
        "<p><strong>{}</strong></p><pre style=\"font-family:monospace;white-space:pre-wrap;\">{}</pre>",
        escape_html(job.description()),
        escape_html(&plain_body)
    );

    deliver(
        smtp,
        recipients,
        secrets,
        subject,
        plain_body,
        html_body,
        &[],
    )
    .await?;
    info!(recipients = ?recipients, trabajo = ?job, "Aviso de reporte fallido enviado");
    Ok(())
}

/// Envía los PDFs del día en uno o varios correos (si superan el límite de tamaño de Gmail).
/// Siempre envía al menos un correo, aunque no haya PDFs, para que la ausencia sea visible.
/// Devuelve cuántos correos se enviaron.
pub async fn send_pdf_reports_email(
    smtp: &SmtpConfig,
    recipients: &[String],
    secrets: &AppSecrets,
    timezone: Tz,
    date: NaiveDate,
    batch: &PdfBatch,
) -> Result<usize> {
    let parts = split_into_parts(&batch.pdfs, MAX_ATTACHMENT_BYTES_PER_EMAIL);
    let total = parts.len();
    for (index, part) in parts.iter().enumerate() {
        let part_label = (total > 1).then(|| (index + 1, total));
        let subject = pdf_subject(date, batch, part_label);
        let plain_body = build_pdf_plain_body(date, batch, part, part_label, timezone);
        let html_body = build_pdf_html_body(date, batch, part, part_label, timezone);
        let attachments: Vec<MailAttachment> = part
            .iter()
            .map(|pdf| MailAttachment {
                filename: &pdf.filename,
                bytes: &pdf.bytes,
            })
            .collect();
        deliver(
            smtp,
            recipients,
            secrets,
            subject,
            plain_body,
            html_body,
            &attachments,
        )
        .await?;
    }
    info!(
        recipients = ?recipients,
        pdfs = batch.pdfs.len(),
        fallidos = batch.failed.len(),
        correos = total,
        "Reportes PDF enviados correctamente"
    );
    Ok(total)
}

/// Reparte los PDFs en grupos que no superen `max_bytes` (un PDF más grande va solo).
/// Sin PDFs devuelve un grupo vacío: el correo informativo se envía igual.
fn split_into_parts(pdfs: &[ReportPdf], max_bytes: usize) -> Vec<Vec<&ReportPdf>> {
    let mut parts: Vec<Vec<&ReportPdf>> = vec![Vec::new()];
    let mut current_size = 0;
    for pdf in pdfs {
        let last = parts.last_mut().expect("siempre hay un grupo");
        if !last.is_empty() && current_size + pdf.bytes.len() > max_bytes {
            parts.push(vec![pdf]);
            current_size = pdf.bytes.len();
        } else {
            last.push(pdf);
            current_size += pdf.bytes.len();
        }
    }
    parts
}

fn pdf_subject(date: NaiveDate, batch: &PdfBatch, part: Option<(usize, usize)>) -> String {
    let fecha = date.format("%Y-%m-%d");
    let suffix = part
        .map(|(i, n)| format!(" (parte {i} de {n})"))
        .unwrap_or_default();
    if batch.found.is_empty() {
        return format!("[Wazuh] Reportes PDF programados ({fecha}): no se generaron reportes hoy");
    }
    let errores = if batch.failed.is_empty() {
        String::new()
    } else {
        format!(", {} con error", batch.failed.len())
    };
    format!(
        "[Wazuh] Reportes PDF programados ({fecha}): {} reporte(s){errores}{suffix}",
        batch.pdfs.len()
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn human_size(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.0} KB", (bytes as f64 / 1024.0).ceil())
    }
}

/// Hora de generación (RFC 3339 del MCP) en la zona configurada; si no se puede leer, tal cual.
fn generated_at(created_at: &str, timezone: Tz) -> String {
    DateTime::parse_from_rfc3339(created_at)
        .map(|t| t.with_timezone(&timezone).format("%H:%M %Z").to_string())
        .unwrap_or_else(|_| created_at.to_string())
}

pub fn build_pdf_plain_body(
    date: NaiveDate,
    batch: &PdfBatch,
    part: &[&ReportPdf],
    part_label: Option<(usize, usize)>,
    timezone: Tz,
) -> String {
    let fecha = date.format("%Y-%m-%d");
    if batch.found.is_empty() {
        return format!(
            "No se encontraron reportes PDF programados generados el {fecha}.\n\n\
             Revisa en el Wazuh Dashboard (Reporting) que las definiciones programadas estén activas\n\
             y que el scheduler haya corrido antes de la hora de envío."
        );
    }

    let mut out = format!(
        "Reportes PDF programados del {fecha}: {} de {} adjuntos",
        batch.pdfs.len(),
        batch.found.len()
    );
    if let Some((i, n)) = part_label {
        out.push_str(&format!(" (este correo es la parte {i} de {n})"));
    }
    out.push_str(".\n\n");
    for pdf in part {
        out.push_str(&format!(
            "- {} | Dashboard: {} | Generado: {} | Archivo: {} | {} | SHA-256: {}\n",
            pdf.report.name,
            pdf.report.dashboard_id.as_deref().unwrap_or("-"),
            generated_at(&pdf.report.created_at, timezone),
            pdf.filename,
            human_size(pdf.bytes.len()),
            sha256_hex(&pdf.bytes)
        ));
    }
    if !batch.failed.is_empty() {
        out.push_str("\nNo se pudieron descargar:\n");
        for (report, cause) in &batch.failed {
            out.push_str(&format!("- {}: {}\n", report.name, cause));
        }
    }
    out
}

fn build_pdf_html_body(
    date: NaiveDate,
    batch: &PdfBatch,
    part: &[&ReportPdf],
    part_label: Option<(usize, usize)>,
    timezone: Tz,
) -> String {
    let fecha = date.format("%Y-%m-%d");
    if batch.found.is_empty() {
        return format!(
            "<p style=\"background:#fff3cd;border:1px solid #e0a800;padding:8px;font-family:sans-serif;\"><strong>No se encontraron reportes PDF programados generados el {fecha}.</strong></p><p style=\"font-family:sans-serif;\">Revisa en el Wazuh Dashboard (Reporting) que las definiciones programadas estén activas y que el scheduler haya corrido antes de la hora de envío.</p>"
        );
    }

    let mut rows = String::new();
    for pdf in part {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td style=\"font-family:monospace;font-size:11px;\">{}</td></tr>",
            escape_html(&pdf.report.name),
            escape_html(pdf.report.dashboard_id.as_deref().unwrap_or("-")),
            escape_html(&generated_at(&pdf.report.created_at, timezone)),
            escape_html(&pdf.filename),
            human_size(pdf.bytes.len()),
            sha256_hex(&pdf.bytes)
        ));
    }

    let part_note = part_label
        .map(|(i, n)| format!(" Este correo es la parte <strong>{i} de {n}</strong>."))
        .unwrap_or_default();
    let failed = if batch.failed.is_empty() {
        String::new()
    } else {
        let items: String = batch
            .failed
            .iter()
            .map(|(report, cause)| {
                format!(
                    "<li><strong>{}</strong>: {}</li>",
                    escape_html(&report.name),
                    escape_html(cause)
                )
            })
            .collect();
        format!(
            "<div style=\"background:#f8d7da;border:1px solid #dc3545;padding:8px;font-family:sans-serif;\"><strong>No se pudieron descargar:</strong><ul>{items}</ul></div>"
        )
    };

    format!(
        r#"<h3>Reportes PDF programados del {fecha}</h3>
<p style="font-family:sans-serif;">Adjuntos: <strong>{} de {}</strong>.{part_note}</p>
{failed}
<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-family:sans-serif;font-size:13px;">
  <thead>
    <tr style="background:#f2f2f2;">
      <th>Reporte</th><th>Dashboard</th><th>Generado</th><th>Archivo</th><th>Tamaño</th><th>SHA-256</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>"#,
        batch.pdfs.len(),
        batch.found.len()
    )
}

/// Construye y envía un correo texto + HTML por SMTP con STARTTLS.
async fn deliver(
    smtp: &SmtpConfig,
    recipients: &[String],
    secrets: &AppSecrets,
    subject: String,
    plain_body: String,
    html_body: String,
    attachments: &[MailAttachment<'_>],
) -> Result<()> {
    anyhow::ensure!(
        !recipients.is_empty(),
        "No hay destinatarios SMTP configurados"
    );

    let from_mailbox: Mailbox = smtp.from.parse().context("SMTP_FROM inválido")?;
    let mut builder = Message::builder().from(from_mailbox).subject(subject);
    for recipient in recipients {
        let mbox: Mailbox = recipient
            .parse()
            .with_context(|| format!("Destinatario SMTP inválido: {recipient}"))?;
        builder = builder.to(mbox);
    }

    let text = MultiPart::alternative()
        .singlepart(
            SinglePart::builder()
                .header(ContentType::TEXT_PLAIN)
                .body(plain_body),
        )
        .singlepart(
            SinglePart::builder()
                .header(ContentType::TEXT_HTML)
                .body(html_body),
        );
    let body = if attachments.is_empty() {
        text
    } else {
        let pdf_type = ContentType::parse("application/pdf").context("Tipo MIME inválido")?;
        attachments
            .iter()
            .fold(MultiPart::mixed().multipart(text), |mixed, file| {
                mixed.singlepart(
                    Attachment::new(file.filename.to_string())
                        .body(file.bytes.to_vec(), pdf_type.clone()),
                )
            })
    };
    let email = builder
        .multipart(body)
        .context("Error al construir el mensaje de correo")?;

    let creds = Credentials::new(
        secrets.smtp_username.expose_secret().to_string(),
        secrets.smtp_password.expose_secret().to_string(),
    );
    let mailer: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .context("Error al configurar relay STARTTLS")?
            .port(smtp.port)
            .credentials(creds)
            .build();

    mailer
        .send(email)
        .await
        .context("Error al enviar el correo vía SMTP")?;
    Ok(())
}

fn local_date(timezone: Tz) -> String {
    Utc::now()
        .with_timezone(&timezone)
        .format("%Y-%m-%d")
        .to_string()
}

fn local_time(utc: DateTime<Utc>, timezone: Tz) -> String {
    utc.with_timezone(&timezone)
        .format("%Y-%m-%d %H:%M %Z")
        .to_string()
}

fn truncation_notice(limit: u32) -> String {
    format!(
        "ATENCIÓN: el MCP devolvió el máximo de {limit} agentes desconectados; el reporte puede estar incompleto. Revisa la consola de Wazuh."
    )
}

pub fn build_plain_body(report: &Report<'_>) -> String {
    let threshold_days = report.threshold_days;
    let mut out = String::new();
    if let Some(limit) = report.truncated_at {
        out.push_str(&truncation_notice(limit));
        out.push_str("\n\n");
    }

    if report.items.is_empty() {
        out.push_str(&format!(
            "No se encontraron equipos con >= {threshold_days} días desconectados en Wazuh."
        ));
        return out;
    }

    out.push_str(&format!(
        "Equipos con >= {threshold_days} días desconectados de Wazuh ({} en total):\n\n",
        report.items.len()
    ));
    for item in report.items {
        let ip = item.agent.ip.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "- ID: {} | Nombre: {} | IP: {} | Días desconectado: {} | Último KeepAlive: {}\n",
            item.agent.id,
            item.agent.name,
            ip,
            item.days_disconnected,
            local_time(item.last_seen_utc, report.timezone)
        ));
    }
    out
}

fn build_html_body(report: &Report<'_>) -> String {
    let threshold_days = report.threshold_days;
    let notice = report
        .truncated_at
        .map(|limit| {
            format!(
                "<p style=\"background:#f8d7da;border:1px solid #dc3545;padding:8px;font-family:sans-serif;\"><strong>{}</strong></p>",
                escape_html(&truncation_notice(limit))
            )
        })
        .unwrap_or_default();

    if report.items.is_empty() {
        return format!(
            "{notice}<p>No se encontraron equipos con &gt;= <strong>{threshold_days}</strong> días desconectados en Wazuh.</p>"
        );
    }

    let mut rows = String::new();
    for item in report.items {
        let ip = item.agent.ip.as_deref().unwrap_or("-");
        let os_name = item
            .agent
            .os
            .as_ref()
            .and_then(|o| o.name.as_deref())
            .unwrap_or("-");
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&item.agent.id),
            escape_html(&item.agent.name),
            escape_html(ip),
            escape_html(os_name),
            item.days_disconnected,
            escape_html(&local_time(item.last_seen_utc, report.timezone))
        ));
    }

    format!(
        r#"{notice}<h3>Reporte diario de agentes Wazuh desconectados (&gt;= {threshold_days} días)</h3>
<p>Total de equipos detectados: <strong>{}</strong></p>
<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-family:sans-serif;font-size:13px;">
  <thead>
    <tr style="background:#f2f2f2;">
      <th>ID</th><th>Nombre</th><th>IP</th><th>SO</th><th>Días desconectado</th><th>Último KeepAlive ({})</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>"#,
        report.items.len(),
        escape_html(report.timezone.name())
    )
}

fn build_failure_body(job: FailedJob, cause: &anyhow::Error) -> String {
    format!(
        "{}\n\n\
         Causa:\n{cause:#}\n\n\
         Qué hacer: revisa que mcp-server-wazuh esté arriba (docker ps / docker logs) y vuelve a\n\
         ejecutarlo con {}.",
        job.description(),
        job.rerun()
    )
}

/// Escapa caracteres HTML peligrosos (OWASP A03 / XSS Prevention) para datos externos de agentes.
fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::WazuhAgent;
    use chrono::TimeZone;

    fn item(name: &str) -> DisconnectedAgentReportItem {
        DisconnectedAgentReportItem {
            agent: WazuhAgent {
                id: "001".to_string(),
                name: name.to_string(),
                ip: None,
                status: "disconnected".to_string(),
                last_keep_alive: None,
                os: None,
            },
            days_disconnected: 6,
            last_seen_utc: Utc.with_ymd_and_hms(2026, 11, 20, 14, 0, 0).unwrap(),
        }
    }

    fn report(items: &[DisconnectedAgentReportItem], truncated_at: Option<u32>) -> Report<'_> {
        Report {
            items,
            threshold_days: 5,
            timezone: chrono_tz::America::Mexico_City,
            test_mode: false,
            truncated_at,
        }
    }

    #[test]
    fn dates_are_shown_in_configured_timezone() {
        let items = [item("PC-01")];
        let body = build_plain_body(&report(&items, None));
        // 14:00 UTC = 08:00 en Ciudad de México (UTC-6, sin horario de verano)
        assert!(body.contains("2026-11-20 08:00 CST"), "{body}");
    }

    #[test]
    fn truncation_notice_appears_in_both_bodies() {
        let items = [item("PC-01")];
        let r = report(&items, Some(500));
        assert!(build_plain_body(&r).starts_with("ATENCIÓN"));
        assert!(build_html_body(&r).contains("máximo de 500 agentes"));
        assert!(!build_plain_body(&report(&items, None)).contains("ATENCIÓN"));
    }

    #[test]
    fn agent_names_are_html_escaped() {
        let items = [item("<b>x</b>")];
        let html = build_html_body(&report(&items, None));
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(!html.contains("<b>x</b>"));
    }

    #[test]
    fn failure_body_includes_full_cause_chain() {
        let err = anyhow::anyhow!("connection refused").context("Falló el handshake MCP");
        let body = build_failure_body(FailedJob::DisconnectedAgents, &err);
        assert!(
            body.contains("Falló el handshake MCP: connection refused"),
            "{body}"
        );
    }

    fn pdf(name: &str, size: usize) -> ReportPdf {
        let mut bytes = b"%PDF".to_vec();
        bytes.resize(size, b'x');
        ReportPdf {
            report: crate::mcp_response::ScheduledReport {
                id: format!("id-{name}"),
                name: name.to_string(),
                dashboard_id: Some("TrwxJqIBtlu0AHLBByja".to_string()),
                created_at: "2026-11-29T14:15:00+00:00".to_string(),
                state: Some("Shared".to_string()),
            },
            filename: format!("{name}.pdf"),
            bytes,
        }
    }

    fn batch_of(pdfs: Vec<ReportPdf>) -> PdfBatch {
        PdfBatch {
            found: pdfs.iter().map(|p| p.report.clone()).collect(),
            pdfs,
            failed: Vec::new(),
        }
    }

    #[test]
    fn splits_pdfs_by_size_limit() {
        let pdfs = vec![pdf("a", 600), pdf("b", 600), pdf("c", 300)];
        let parts = split_into_parts(&pdfs, 1000);
        let names: Vec<Vec<&str>> = parts
            .iter()
            .map(|p| p.iter().map(|x| x.report.name.as_str()).collect())
            .collect();
        assert_eq!(names, vec![vec!["a"], vec!["b", "c"]]);
        assert_eq!(
            split_into_parts(&[], 1000).len(),
            1,
            "sin PDFs se envía un correo informativo"
        );
    }

    #[test]
    fn pdf_body_lists_reports_in_local_time_with_hash() {
        let batch = batch_of(vec![pdf("TMV1 Resumen diario P3", 100)]);
        let part: Vec<&ReportPdf> = batch.pdfs.iter().collect();
        let date = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        let body = build_pdf_plain_body(date, &batch, &part, None, chrono_tz::America::Mexico_City);
        assert!(body.contains("1 de 1 adjuntos"), "{body}");
        assert!(body.contains("08:15 CST"), "{body}");
        assert!(body.contains(&sha256_hex(&batch.pdfs[0].bytes)));
    }

    #[test]
    fn pdf_subject_reports_missing_and_failed() {
        let date = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        assert!(
            pdf_subject(date, &PdfBatch::default(), None).contains("no se generaron reportes hoy")
        );
        let mut batch = batch_of(vec![pdf("a", 10)]);
        batch
            .failed
            .push((pdf("b", 10).report, "timeout".to_string()));
        batch.found.push(batch.failed[0].0.clone());
        let subject = pdf_subject(date, &batch, Some((1, 2)));
        assert!(
            subject.ends_with("1 reporte(s), 1 con error (parte 1 de 2)"),
            "{subject}"
        );
    }

    #[test]
    fn pdf_html_escapes_report_names() {
        let batch = batch_of(vec![pdf("<script>x</script>", 10)]);
        let part: Vec<&ReportPdf> = batch.pdfs.iter().collect();
        let date = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        let html = build_pdf_html_body(date, &batch, &part, None, chrono_tz::UTC);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }
}
