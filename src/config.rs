use anyhow::{Context, Result};
use chrono_tz::Tz;
use secrecy::SecretString;
use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub mcp: McpConfig,
    pub vault: VaultConfig,
    pub cron_schedule: String,
    pub cron_timezone: Tz,
    pub disconnected_days_threshold: i64,
    pub run_on_startup: bool,
    pub smtp: SmtpConfig,
    pub pdf_reports: PdfReportsConfig,
}

/// Envío diario de los PDFs generados por los reportes programados del Wazuh Dashboard
/// (los obtiene el MCP; el reporteador solo los pide y los envía por correo).
#[derive(Debug, Clone)]
pub struct PdfReportsConfig {
    pub enabled: bool,
    /// Cron con segundos (PDF_REPORTS_SCHEDULE), en la zona de CRON_TIMEZONE.
    pub schedule: String,
    /// IDs de dashboard de origen (PDF_REPORTS_DASHBOARDS); vacío = todos los reportes programados.
    pub dashboards: Vec<String>,
    /// Tiempo máximo para listar y generar todos los PDFs (PDF_REPORTS_TIMEOUT_SECS).
    pub timeout_secs: u64,
}

/// Servidor MCP de Wazuh desplegado de forma independiente (Streamable HTTP).
/// El reporteador no conoce ni maneja credenciales: solo envía la solicitud al MCP.
#[derive(Debug, Clone)]
pub struct McpConfig {
    pub url: String,
    pub verify_tls: bool,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub addr: String,
    pub secret_path: String,
    pub verify_tls: bool,
    /// Ruta a un certificado de CA (PEM) adicional para validar el TLS de Vault (VAULT_CACERT).
    pub ca_cert_path: Option<String>,
    pub role_id: Option<SecretString>,
    pub secret_id: Option<SecretString>,
    pub token: Option<SecretString>,
}

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub to: Vec<String>,
    /// Destinatarios del modo `--test-email` (SMTP_TEST_TO). Si está vacío se usa `to`.
    pub test_to: Vec<String>,
}

impl SmtpConfig {
    pub fn test_recipients(&self) -> &[String] {
        if self.test_to.is_empty() {
            &self.to
        } else {
            &self.test_to
        }
    }
}

/// Lee una variable booleana del entorno (ver [`parse_bool`]).
fn env_bool(name: &str, default: bool) -> Result<bool> {
    parse_bool(name, env::var(name).ok().as_deref(), default)
}

/// Solo acepta `true` o `false` (sin distinguir mayúsculas ni espacios). Ausente o vacío usa el
/// valor por defecto. Cualquier otro valor es un error: un error de escritura como `ture` o `1`
/// no debe desactivar en silencio un control como la verificación TLS.
fn parse_bool(name: &str, raw: Option<&str>, default: bool) -> Result<bool> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => {
            anyhow::bail!("{name} debe ser 'true' o 'false' (valor recibido: '{other}')")
        }
    }
}

/// Lista separada por comas, sin espacios ni elementos vacíos.
fn parse_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

impl Config {
    pub fn from_env() -> Result<Self> {
        // El MCP corre en el mismo servidor (puerto 8080) y gestiona toda la autenticación con Wazuh.
        let mcp_url = env::var("MCP_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8080/mcp".to_string());
        let mcp_url = mcp_url.trim().to_string();
        anyhow::ensure!(
            mcp_url.starts_with("https://") || mcp_url.starts_with("http://"),
            "MCP_URL debe iniciar con http:// o https://"
        );

        // OWASP / NIST SC-8: Verificación TLS habilitada por defecto
        let mcp = McpConfig {
            url: mcp_url,
            verify_tls: env_bool("MCP_VERIFY_TLS", true)?,
            timeout_secs: env::var("MCP_TIMEOUT_SECS")
                .unwrap_or_else(|_| "60".to_string())
                .parse()
                .context("MCP_TIMEOUT_SECS debe ser un número entero")?,
        };
        anyhow::ensure!(mcp.timeout_secs > 0, "MCP_TIMEOUT_SECS debe ser mayor a 0");

        let vault = VaultConfig {
            // OWASP / NIST SC-8: HTTPS por defecto, igual que docker-compose.yml
            addr: env::var("VAULT_ADDR").unwrap_or_else(|_| "https://vault:8200".to_string()),
            secret_path: env::var("VAULT_SECRET_PATH")
                .unwrap_or_else(|_| "secret/data/wazuh-reporter".to_string()),
            verify_tls: env_bool("VAULT_VERIFY_TLS", true)?,
            ca_cert_path: env::var("VAULT_CACERT")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            role_id: env::var("VAULT_ROLE_ID")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::from),
            secret_id: env::var("VAULT_SECRET_ID")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::from),
            token: env::var("VAULT_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::from),
        };

        let cron_schedule = env::var("CRON_SCHEDULE").unwrap_or_else(|_| "0 0 8 * * *".to_string());
        let tz_str =
            env::var("CRON_TIMEZONE").unwrap_or_else(|_| "America/Mexico_City".to_string());
        let cron_timezone: Tz = tz_str
            .parse()
            .with_context(|| format!("Zona horaria inválida en CRON_TIMEZONE: {tz_str}"))?;

        let disconnected_days_threshold = env::var("DISCONNECTED_DAYS_THRESHOLD")
            .unwrap_or_else(|_| "5".to_string())
            .parse::<i64>()
            .context("DISCONNECTED_DAYS_THRESHOLD debe ser un número entero")?;
        anyhow::ensure!(
            disconnected_days_threshold > 0,
            "DISCONNECTED_DAYS_THRESHOLD debe ser mayor a 0"
        );

        let run_on_startup = env_bool("RUN_ON_STARTUP", false)?;

        let smtp = SmtpConfig {
            host: env::var("SMTP_HOST").context("Falta SMTP_HOST")?,
            port: env::var("SMTP_PORT")
                .unwrap_or_else(|_| "587".to_string())
                .parse()
                .context("SMTP_PORT inválido")?,
            from: env::var("SMTP_FROM").context("Falta SMTP_FROM")?,
            to: parse_list(&env::var("SMTP_TO").context("Falta SMTP_TO")?),
            test_to: parse_list(&env::var("SMTP_TEST_TO").unwrap_or_default()),
        };

        anyhow::ensure!(
            !smtp.to.is_empty(),
            "SMTP_TO debe tener al menos un destinatario"
        );

        let pdf_reports = PdfReportsConfig {
            enabled: env_bool("PDF_REPORTS_ENABLED", true)?,
            schedule: env::var("PDF_REPORTS_SCHEDULE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "0 20 8 * * *".to_string()),
            dashboards: parse_list(&env::var("PDF_REPORTS_DASHBOARDS").unwrap_or_default()),
            timeout_secs: env::var("PDF_REPORTS_TIMEOUT_SECS")
                .unwrap_or_else(|_| "900".to_string())
                .parse()
                .context("PDF_REPORTS_TIMEOUT_SECS debe ser un número entero")?,
        };
        anyhow::ensure!(
            pdf_reports.timeout_secs > 0,
            "PDF_REPORTS_TIMEOUT_SECS debe ser mayor a 0"
        );

        Ok(Self {
            mcp,
            vault,
            cron_schedule,
            cron_timezone,
            disconnected_days_threshold,
            run_on_startup,
            smtp,
            pdf_reports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_bool, parse_list};

    #[test]
    fn list_splits_on_commas_and_drops_blanks() {
        assert_eq!(
            parse_list(" 3rw9JqIBtlu0AHLBZyop, TrwxJqIBtlu0AHLBByja ,,"),
            vec!["3rw9JqIBtlu0AHLBZyop", "TrwxJqIBtlu0AHLBByja"]
        );
        assert!(parse_list("").is_empty());
    }

    #[test]
    fn bool_accepts_only_true_or_false() {
        assert!(parse_bool("X", Some("true"), false).unwrap());
        assert!(parse_bool("X", Some(" TRUE "), false).unwrap());
        assert!(!parse_bool("X", Some("False"), true).unwrap());
    }

    #[test]
    fn bool_missing_or_empty_uses_default() {
        assert!(parse_bool("X", None, true).unwrap());
        assert!(!parse_bool("X", Some(""), false).unwrap());
    }

    #[test]
    fn bool_rejects_ambiguous_values() {
        for raw in ["1", "0", "yes", "no", "ture"] {
            assert!(
                parse_bool("X", Some(raw), true).is_err(),
                "{raw} debería rechazarse"
            );
        }
    }
}
