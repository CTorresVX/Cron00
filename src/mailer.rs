use crate::config::SmtpConfig;
use crate::filter::DisconnectedAgentReportItem;
use crate::vault::AppSecrets;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart, SinglePart, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use secrecy::ExposeSecret;
use tracing::info;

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

    deliver(smtp, recipients, secrets, subject, plain_body, html_body).await?;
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
    cause: &anyhow::Error,
) -> Result<()> {
    let subject = format!(
        "[Wazuh] Reporte diario ({}): FALLÓ, no se pudo obtener la lista de equipos",
        local_date(timezone)
    );
    let plain_body = build_failure_body(cause);
    let html_body = format!(
        "<p><strong>El reporte diario de equipos desconectados no se pudo generar.</strong></p><pre style=\"font-family:monospace;white-space:pre-wrap;\">{}</pre>",
        escape_html(&plain_body)
    );

    deliver(smtp, recipients, secrets, subject, plain_body, html_body).await?;
    info!(recipients = ?recipients, "Aviso de reporte fallido enviado");
    Ok(())
}

/// Construye y envía un correo texto + HTML por SMTP con STARTTLS.
async fn deliver(
    smtp: &SmtpConfig,
    recipients: &[String],
    secrets: &AppSecrets,
    subject: String,
    plain_body: String,
    html_body: String,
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

    let email = builder
        .multipart(
            MultiPart::alternative()
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_PLAIN)
                        .body(plain_body),
                )
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_HTML)
                        .body(html_body),
                ),
        )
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

fn build_failure_body(cause: &anyhow::Error) -> String {
    format!(
        "El reporte diario de equipos desconectados no se pudo generar.\n\n\
         Causa:\n{cause:#}\n\n\
         Qué hacer: revisa que mcp-server-wazuh esté arriba (docker ps / docker logs) y vuelve a\n\
         generar el reporte con --run-once (docs/OPERACION.md, sección 9.2)."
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
        let body = build_failure_body(&err);
        assert!(
            body.contains("Falló el handshake MCP: connection refused"),
            "{body}"
        );
    }
}
