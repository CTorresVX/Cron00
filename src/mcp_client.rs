use crate::config::McpConfig;
use crate::filter::WazuhAgent;
use anyhow::{Context, Result};
use rmcp::{
    ServiceExt,
    model::CallToolRequestParam,
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};
use std::time::Duration;
use tracing::{debug, info, warn};

const AGENTS_TOOL: &str = "get_wazuh_agents";

/// Conecta por HTTP (MCP Streamable HTTP) con el servidor `mcp-server-wazuh` independiente que
/// corre en el mismo host. Toda la autenticación con Wazuh vive del lado del MCP (su propio .env);
/// el reporteador solo envía la solicitud de la herramienta a ejecutar.
pub async fn fetch_wazuh_agents(mcp: &McpConfig) -> Result<Vec<WazuhAgent>> {
    let timeout = Duration::from_secs(mcp.timeout_secs);
    tokio::time::timeout(timeout, fetch_inner(mcp))
        .await
        .with_context(|| format!("Tiempo de espera agotado ({}s) consultando el servidor MCP", mcp.timeout_secs))?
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
        "limit": 500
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

    anyhow::ensure!(
        call_result.is_error != Some(true),
        "El servidor MCP reportó un error al ejecutar {AGENTS_TOOL}"
    );

    parse_agents_from_tool_result(&call_result)
}

/// Destinos considerados locales: el propio host o el host visto desde Docker.
fn is_local_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host_port = rest.split('/').next().unwrap_or_default();
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    matches!(
        host,
        "localhost" | "127.0.0.1" | "::1" | "host.docker.internal"
    )
}

fn parse_agents_from_tool_result(result: &rmcp::model::CallToolResult) -> Result<Vec<WazuhAgent>> {
    let mut combined_text = String::new();
    for content in &result.content {
        if let Some(text) = content.as_text() {
            combined_text.push_str(&text.text);
        }
    }

    debug!(bytes = combined_text.len(), "Respuesta recibida del MCP de Wazuh");

    let parsed: Value = serde_json::from_str(&combined_text)
        .context("La respuesta de mcp-server-wazuh no es JSON válido")?;

    let items = if let Some(arr) = parsed.as_array() {
        arr.clone()
    } else if let Some(arr) = parsed
        .pointer("/data/affected_items")
        .and_then(|v| v.as_array())
    {
        arr.clone()
    } else if let Some(arr) = parsed.get("affected_items").and_then(|v| v.as_array()) {
        arr.clone()
    } else if let Some(arr) = parsed.get("agents").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        Vec::new()
    };

    let agents: Vec<WazuhAgent> = items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<WazuhAgent>(item).ok())
        .collect();

    Ok(agents)
}
