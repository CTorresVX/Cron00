use anyhow::{Context, Result};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::time::Duration;
use tracing::info;

use crate::config::VaultConfig;

/// Secretos obtenidos dinámicamente desde HashiCorp Vault (solo en memoria RAM).
/// Al usar `SecretString`, no implementan `Display` ni exponen su valor en logs `Debug`
/// y se limpian de memoria al hacer drop (OWASP Secrets Management / NIST SC-28).
pub struct AppSecrets {
    pub smtp_username: SecretString,
    pub smtp_password: SecretString,
}

#[derive(Deserialize)]
struct AppRoleLoginResponse {
    auth: VaultAuth,
}

#[derive(Deserialize)]
struct VaultAuth {
    client_token: SecretString,
}

#[derive(Deserialize)]
struct KvV2Response {
    data: KvV2Data,
}

#[derive(Deserialize)]
struct KvV2Data {
    data: VaultSecretPayload,
}

#[derive(Deserialize)]
struct VaultSecretPayload {
    smtp_username: SecretString,
    smtp_password: SecretString,
}

/// Obtiene las credenciales desde HashiCorp Vault KV v2 usando AppRole o Token efímero.
pub async fn fetch_secrets_from_vault(vault: &VaultConfig) -> Result<AppSecrets> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(!vault.verify_tls);

    // CA interna que firmó el certificado de Vault (las CA públicas ya vienen incluidas).
    if let Some(path) = &vault.ca_cert_path {
        let pem =
            std::fs::read(path).with_context(|| format!("No se pudo leer VAULT_CACERT: {path}"))?;
        let ca = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("VAULT_CACERT no es un certificado PEM válido: {path}"))?;
        builder = builder.add_root_certificate(ca);
    }

    let client = builder
        .build()
        .context("Error al inicializar cliente HTTP para Vault")?;

    let token = authenticate(&client, vault).await?;
    let secret_url = format!(
        "{}/v1/{}",
        vault.addr.trim_end_matches('/'),
        vault.secret_path.trim_start_matches('/')
    );

    info!(vault_addr = %vault.addr, secret_path = %vault.secret_path, "Consultando secretos en Vault");

    let resp = client
        .get(&secret_url)
        .header("X-Vault-Token", token.expose_secret())
        .send()
        .await
        .context("No se pudo conectar con HashiCorp Vault")?;

    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("Vault respondió con error HTTP {status} al leer {secret_url}");
    }

    let kv: KvV2Response = resp
        .json()
        .await
        .context("Respuesta inválida de Vault KV v2")?;

    let payload = kv.data.data;
    Ok(AppSecrets {
        smtp_username: payload.smtp_username,
        smtp_password: payload.smtp_password,
    })
}

async fn authenticate(client: &Client, vault: &VaultConfig) -> Result<SecretString> {
    if let (Some(role_id), Some(secret_id)) = (&vault.role_id, &vault.secret_id) {
        let login_url = format!("{}/v1/auth/approle/login", vault.addr.trim_end_matches('/'));
        let body = serde_json::json!({
            "role_id": role_id.expose_secret(),
            "secret_id": secret_id.expose_secret(),
        });

        let resp = client
            .post(&login_url)
            .json(&body)
            .send()
            .await
            .context("Error en autenticación AppRole contra Vault")?;

        if !resp.status().is_success() {
            anyhow::bail!(
                "Falló autenticación AppRole en Vault (HTTP {})",
                resp.status()
            );
        }

        let parsed: AppRoleLoginResponse = resp
            .json()
            .await
            .context("Respuesta inválida en login AppRole de Vault")?;
        return Ok(parsed.auth.client_token);
    }

    if let Some(token) = &vault.token {
        return Ok(token.clone());
    }

    anyhow::bail!(
        "Configura VAULT_ROLE_ID + VAULT_SECRET_ID (recomendado) o VAULT_TOKEN en memoria para autenticar contra Vault"
    )
}
