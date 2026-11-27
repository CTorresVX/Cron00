use crate::config::SmtpConfig;
use crate::filter::DisconnectedAgentReportItem;
use crate::vault::AppSecrets;
use anyhow::{Context, Result};
use chrono::Utc;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart, SinglePart, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use secrecy::ExposeSecret;
use tracing::info;

pub async fn send_report_email(
    smtp: &SmtpConfig,
    secrets: &AppSecrets,
    items: &[DisconnectedAgentReportItem],
    threshold_days: i64,
) -> Result<()> {
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let subject = format!(
        "[Wazuh] Reporte diario ({today}): {} equipo(s) con >= {threshold_days} días desconectados",
        items.len()
    );

    let plain_body = build_plain_body(items, threshold_days);
    let html_body = build_html_body(items, threshold_days);

    let from_mailbox: Mailbox = smtp.from.parse().context("SMTP_FROM inválido")?;
    let mut builder = Message::builder().from(from_mailbox).subject(subject);

    for recipient in &smtp.to {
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

    info!(recipients = ?smtp.to, count = items.len(), "Reporte SMTP enviado correctamente");
    Ok(())
}

fn build_plain_body(items: &[DisconnectedAgentReportItem], threshold_days: i64) -> String {
    if items.is_empty() {
        return format!(
            "No se encontraron equipos con >= {threshold_days} días desconectados en Wazuh."
        );
    }

    let mut out = format!(
        "Equipos con >= {threshold_days} días desconectados de Wazuh ({} en total):\n\n",
        items.len()
    );
    for item in items {
        let ip = item.agent.ip.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "- ID: {} | Nombre: {} | IP: {} | Días desconectado: {} | Último KeepAlive (UTC): {}\n",
            item.agent.id,
            item.agent.name,
            ip,
            item.days_disconnected,
            item.last_seen_utc.format("%Y-%m-%d %H:%M:%S")
        ));
    }
    out
}

fn build_html_body(items: &[DisconnectedAgentReportItem], threshold_days: i64) -> String {
    if items.is_empty() {
        return format!(
            "<p>No se encontraron equipos con &gt;= <strong>{threshold_days}</strong> días desconectados en Wazuh.</p>"
        );
    }

    let mut rows = String::new();
    for item in items {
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
            item.last_seen_utc.format("%Y-%m-%d %H:%M:%S UTC")
        ));
    }

    format!(
        r#"<h3>Reporte diario de agentes Wazuh desconectados (&gt;= {threshold_days} días)</h3>
<p>Total de equipos detectados: <strong>{}</strong></p>
<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-family:sans-serif;font-size:13px;">
  <thead>
    <tr style="background:#f2f2f2;">
      <th>ID</th><th>Nombre</th><th>IP</th><th>SO</th><th>Días desconectado</th><th>Último KeepAlive</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>"#,
        items.len()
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
