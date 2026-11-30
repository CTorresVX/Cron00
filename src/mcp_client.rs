use crate::config::McpConfig;
use crate::filter::WazuhAgent;
use crate::mcp_response::{self, ScheduledReport};
use anyhow::{Context, Result};
use chrono::NaiveDate;
use chrono_tz::Tz;
use rmcp::{
    ServiceExt,
    model::{CallToolRequestParam, CallToolResult},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::time::Duration;
use tracing::{debug, info, warn};

const AGENTS_TOOL: &str = "get_wazuh_agents";
const SCHEDULED_REPORTS_TOOL: &str = "get_wazuh_scheduled_reports";
const REPORT_PDF_TOOL: &str = "get_wazuh_report_pdf";

/// Máximo de agentes que se piden al MCP (no admite paginación). Si llegan exactamente estos,
/// el reporte puede estar incompleto.
pub const AGENTS_LIMIT: u32 = 500;

/// Consulta los agentes desconectados al servidor `mcp-server-wazuh` independiente que corre en el
/// mismo host. Toda la autenticación con Wazuh vive del lado del MCP (su propio .env); el
/// reporteador solo envía la solicitud de la herramienta a ejecutar.
pub async fn fetch_wazuh_agents(mcp: &McpConfig) -> Result<Vec<WazuhAgent>> {
    with_timeout(mcp.timeout_secs, async {
        let session = McpSession::connect(mcp).await?;
        let result = agents_via(&session).await;
        session.close().await;
        result
    })
    .await
}

async fn agents_via(session: &McpSession) -> Result<Vec<WazuhAgent>> {
    let result = session
        .call(
            AGENTS_TOOL,
            json!({ "status": "disconnected", "limit": AGENTS_LIMIT }),
        )
        .await?;
    let texts = tool_texts(&result);
    debug!(bloques = texts.len(), "Respuesta recibida del MCP de Wazuh");
    mcp_response::parse_agents(&texts)
}

/// Qué reportes PDF buscar: los generados por el scheduler del Dashboard en `date` (zona `timezone`).
#[derive(Debug, Clone)]
pub struct PdfQuery {
    pub date: NaiveDate,
    pub timezone: Tz,
    /// IDs de dashboard de origen; vacío = todos.
    pub dashboards: Vec<String>,
}

/// PDF descargado de un reporte programado.
#[derive(Debug, Clone)]
pub struct ReportPdf {
    pub report: ScheduledReport,
    pub filename: String,
    pub bytes: Vec<u8>,
}

/// Resultado de la búsqueda y descarga de los PDFs del día.
#[derive(Debug, Default)]
pub struct PdfBatch {
    /// Reportes programados encontrados para el día.
    pub found: Vec<ScheduledReport>,
    /// PDFs descargados correctamente.
    pub pdfs: Vec<ReportPdf>,
    /// Reportes encontrados cuyo PDF no se pudo descargar, con la causa.
    pub failed: Vec<(ScheduledReport, String)>,
}

/// Lista los reportes programados del día y descarga sus PDFs a través del MCP.
/// Un error al listar es un error del lote; un error al descargar un PDF solo marca ese reporte.
pub async fn fetch_scheduled_pdfs(
    mcp: &McpConfig,
    query: &PdfQuery,
    timeout_secs: u64,
) -> Result<PdfBatch> {
    with_timeout(timeout_secs, async {
        let session = McpSession::connect(mcp).await?;
        let result = pdfs_via(&session, query).await;
        session.close().await;
        result
    })
    .await
}

async fn pdfs_via(session: &McpSession, query: &PdfQuery) -> Result<PdfBatch> {
    let listed = session
        .call(
            SCHEDULED_REPORTS_TOOL,
            json!({
                "date": query.date.format("%Y-%m-%d").to_string(),
                "timezone": query.timezone.name(),
                "dashboard_ids": query.dashboards,
            }),
        )
        .await?;
    let found = mcp_response::parse_scheduled_reports(&tool_texts(&listed))?;
    info!(
        encontrados = found.len(),
        fecha = %query.date,
        "Reportes programados del día"
    );

    let mut batch = PdfBatch {
        found: found.clone(),
        ..Default::default()
    };
    for report in found {
        let downloaded = session
            .call(
                REPORT_PDF_TOOL,
                json!({ "report_id": report.id, "timezone": query.timezone.name() }),
            )
            .await
            .and_then(|result| mcp_response::parse_report_pdf(&result, &report.id));
        match downloaded {
            Ok((filename, bytes)) => {
                info!(reporte = %report.name, archivo = %filename, bytes = bytes.len(), "PDF descargado");
                batch.pdfs.push(ReportPdf {
                    report,
                    filename,
                    bytes,
                });
            }
            Err(err) => {
                warn!(reporte = %report.name, error = %format!("{err:#}"), "No se pudo descargar el PDF");
                batch.failed.push((report, format!("{err:#}")));
            }
        }
    }
    Ok(batch)
}

async fn with_timeout<T>(secs: u64, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(secs), work)
        .await
        .with_context(|| {
            format!("Tiempo de espera agotado ({secs}s) consultando el servidor MCP")
        })?
}

type McpClient = rmcp::service::RunningService<rmcp::RoleClient, ()>;

/// Sesión MCP (Streamable HTTP) con la lista de herramientas que expone el servidor.
struct McpSession {
    client: McpClient,
    tools: HashSet<String>,
}

impl McpSession {
    async fn connect(mcp: &McpConfig) -> Result<Self> {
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

        let tools = match client.list_tools(Default::default()).await {
            Ok(list) => list.tools.into_iter().map(|t| t.name.to_string()).collect(),
            Err(err) => {
                let _ = client.cancel().await;
                return Err(err).context("No se pudieron listar las herramientas del servidor MCP");
            }
        };
        Ok(Self { client, tools })
    }

    /// Ejecuta una herramienta; un resultado marcado como error del lado del MCP es un error.
    async fn call(&self, tool: &str, arguments: Value) -> Result<CallToolResult> {
        anyhow::ensure!(
            self.tools.contains(tool),
            "El servidor MCP no expone la herramienta {tool} (¿versión del MCP anterior a la requerida?)"
        );
        info!(tool, "Invocando herramienta MCP de Wazuh");

        let result = self
            .client
            .call_tool(CallToolRequestParam {
                name: tool.to_string().into(),
                arguments: arguments.as_object().cloned(),
            })
            .await
            .with_context(|| format!("Error al ejecutar la herramienta MCP {tool}"))?;

        anyhow::ensure!(
            result.is_error != Some(true),
            "El servidor MCP reportó un error al ejecutar {tool}: {}",
            tool_texts(&result).join(" | ")
        );
        Ok(result)
    }

    async fn close(self) {
        if let Err(err) = self.client.cancel().await {
            debug!(error = ?err, "No se pudo cerrar limpiamente la sesión MCP");
        }
    }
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

/// Textos de la respuesta de una herramienta.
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
