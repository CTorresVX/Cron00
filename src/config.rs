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
            verify_tls: env::var("MCP_VERIFY_TLS")
                .unwrap_or_else(|_| "true".to_string())
                .eq_ignore_ascii_case("true"),
            timeout_secs: env::var("MCP_TIMEOUT_SECS")
                .unwrap_or_else(|_| "60".to_string())
                .parse()
                .context("MCP_TIMEOUT_SECS debe ser un número entero")?,
        };
        anyhow::ensure!(mcp.timeout_secs > 0, "MCP_TIMEOUT_SECS debe ser mayor a 0");

        let vault = VaultConfig {
            addr: env::var("VAULT_ADDR").unwrap_or_else(|_| "http://vault:8200".to_string()),
            secret_path: env::var("VAULT_SECRET_PATH")
                .unwrap_or_else(|_| "secret/data/wazuh-reporter".to_string()),
            verify_tls: env::var("VAULT_VERIFY_TLS")
                .unwrap_or_else(|_| "true".to_string())
                .eq_ignore_ascii_case("true"),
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

        let cron_schedule =
            env::var("CRON_SCHEDULE").unwrap_or_else(|_| "0 0 8 * * *".to_string());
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

        let run_on_startup = env::var("RUN_ON_STARTUP")
            .unwrap_or_else(|_| "false".to_string())
            .eq_ignore_ascii_case("true");

        let smtp = SmtpConfig {
            host: env::var("SMTP_HOST").context("Falta SMTP_HOST")?,
            port: env::var("SMTP_PORT")
                .unwrap_or_else(|_| "587".to_string())
                .parse()
                .context("SMTP_PORT inválido")?,
            from: env::var("SMTP_FROM").context("Falta SMTP_FROM")?,
            to: env::var("SMTP_TO")
                .context("Falta SMTP_TO")?
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        anyhow::ensure!(!smtp.to.is_empty(), "SMTP_TO debe tener al menos un destinatario");

        Ok(Self {
            mcp,
            vault,
            cron_schedule,
            cron_timezone,
            disconnected_days_threshold,
            run_on_startup,
            smtp,
        })
    }
}
