use crate::config::McpConfig;
use crate::filter::WazuhAgent;
use crate::mcp_response;
use anyhow::{Context, Result};
use rmcp::{
    ServiceExt,
    model::{CallToolRequestParam, CallToolResult},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::json;
use std::time::Duration;
use tracing::{debug, info, warn};

const AGENTS_TOOL: &str = "get_wazuh_agents";
/// Máximo de agentes que se piden al MCP (no admite paginación). Si llegan exactamente estos,
/// el reporte puede estar incompleto.
pub const AGENTS_LIMIT: u32 = 500;

/// Conecta por HTTP (MCP Streamable HTTP) con el servidor `mcp-server-wazuh` independiente que
/// corre en el mismo host. Toda la autenticación con Wazuh vive del lado del MCP (su propio .env);
/// el reporteador solo envía la solicitud de la herramienta a ejecutar.
pub async fn fetch_wazuh_agents(mcp: &McpConfig) -> Result<Vec<WazuhAgent>> {
    let timeout = Duration::from_secs(mcp.timeout_secs);
    tokio::time::timeout(timeout, fetch_inner(mcp))
        .await
        .with_context(|| {
            format!(
                "Tiempo de espera agotado ({}s) consultando el servidor MCP",
                mcp.timeout_secs
            )
        })?
}

async fn fetch_inner(mcp: &McpConfig) -> Result<Vec<WazuhAgent>> {
    if mcp.url.starts_with("http://") && !is_local_url(&mcp.url) {
        warn!(url = %mcp.url, "MCP_URL apunta a un host remoto sin TLS; el MCP debería estar en el mismo servidor");
    }
    info!(url = %mcp.url, "Conectando con el servidor MCP de Wazuh vía HTTP");

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(!mcp.verify_tls)
        .build()
        .context("Error al inicializar cliente HTTP para el servidor MCP")?;

    let transport_cfg = StreamableHttpClientTransportConfig::with_uri(mcp.url.as_str());
    let transport = StreamableHttpClientTransport::with_client(http, transport_cfg);

    let client = ()
        .serve(transport)
        .await
        .context("Falló el handshake MCP con el servidor de Wazuh")?;

    let result = call_agents_tool(&client).await;
    if let Err(err) = client.cancel().await {
        debug!(error = ?err, "No se pudo cerrar limpiamente la sesión MCP");
    }
    result
}

async fn call_agents_tool(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
) -> Result<Vec<WazuhAgent>> {
    let tools_result = client
        .list_tools(Default::default())
        .await
        .context("No se pudieron listar las herramientas del servidor MCP")?;

    anyhow::ensure!(
        tools_result.tools.iter().any(|t| t.name == AGENTS_TOOL),
        "El servidor MCP no expone la herramienta {AGENTS_TOOL}"
    );

    info!(tool = AGENTS_TOOL, "Invocando herramienta MCP de Wazuh");

    let arguments = json!({
        "status": "disconnected",
        "limit": AGENTS_LIMIT
    })
    .as_object()
    .cloned();

    let call_result = client
        .call_tool(CallToolRequestParam {
            name: AGENTS_TOOL.into(),
            arguments,
        })
        .await
        .context("Error al ejecutar la herramienta MCP en Wazuh")?;

    let texts = tool_texts(&call_result);
    anyhow::ensure!(
        call_result.is_error != Some(true),
        "El servidor MCP reportó un error al ejecutar {AGENTS_TOOL}: {}",
        texts.join(" | ")
    );

    debug!(bloques = texts.len(), "Respuesta recibida del MCP de Wazuh");
    mcp_response::parse_agents(&texts)
}

/// Destinos considerados locales: el propio host o el host visto desde Docker.
fn is_local_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "host.docker.internal")
        )
    })
}

/// Textos de la respuesta de la herramienta (un bloque por agente en mcp-server-wazuh).
fn tool_texts(result: &CallToolResult) -> Vec<&str> {
    result
        .content
        .iter()
        .filter_map(|content| content.as_text())
        .map(|text| text.text.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::is_local_url;

    #[test]
    fn recognizes_local_hosts() {
        for url in [
            "http://127.0.0.1:8080/mcp",
            "http://localhost:8080/mcp",
            "http://[::1]:8080/mcp",
            "http://host.docker.internal:8080/mcp",
        ] {
            assert!(is_local_url(url), "{url} debería ser local");
        }
    }

    #[test]
    fn remote_or_invalid_hosts_are_not_local() {
        for url in [
            "http://10.0.0.5:8080/mcp",
            "http://mcp.ejemplo.com/mcp",
            "no es url",
        ] {
            assert!(!is_local_url(url), "{url} no debería ser local");
        }
    }
}
