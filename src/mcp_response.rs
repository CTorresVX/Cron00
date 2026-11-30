//! Interpreta la respuesta de la herramienta `get_wazuh_agents` de `mcp-server-wazuh`.
//!
//! El servidor devuelve **un bloque de texto legible por agente**, por ejemplo:
//!
//! ```text
//! Agent ID: 001
//! Name: PC-01
//! Status: 🔴 DISCONNECTED
//! IP: 10.0.0.10
//! OS: Microsoft Windows 11 Pro 10.0 (x86_64)
//! Last Keep Alive: 2026-11-20T14:00:00Z
//! ```
//!
//! Cuando ningún agente coincide, responde con éxito un único texto `No ... found ...`.
//! Se acepta también una respuesta JSON (lista de agentes de la API de Wazuh) por compatibilidad.
//!
//! Cualquier formato no reconocido es un **error**: un reporte de seguridad no debe decir
//! "no hay equipos" cuando en realidad no pudo leer la respuesta.

use crate::filter::{AgentOs, WazuhAgent};
use anyhow::{Context, Result, bail};
use base64::Engine;
use rmcp::model::{CallToolResult, ResourceContents};
use serde::Deserialize;
use serde_json::Value;

/// Convierte los bloques de texto devueltos por la herramienta en agentes.
pub fn parse_agents(texts: &[&str]) -> Result<Vec<WazuhAgent>> {
    let blocks: Vec<&str> = texts
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect();

    match blocks.as_slice() {
        [] => bail!("El servidor MCP devolvió una respuesta vacía"),
        [only] if is_no_match(only) => Ok(Vec::new()),
        [only] if only.starts_with('[') || only.starts_with('{') => parse_json(only),
        _ => blocks.iter().map(|block| parse_text_block(block)).collect(),
    }
}

/// Respuesta de éxito sin resultados: "No Wazuh agents matching ... found ...".
fn is_no_match(block: &str) -> bool {
    block.starts_with("No ") && block.contains("found") && !block.contains("Agent ID:")
}

fn parse_text_block(block: &str) -> Result<WazuhAgent> {
    let mut id = None;
    let mut name = None;
    let mut status = None;
    let mut ip = None;
    let mut os = None;
    let mut last_keep_alive = None;

    for line in block.lines() {
        // Las claves no contienen ':'; el valor puede contenerlos (p. ej. la hora).
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "Agent ID" => id = Some(value.trim_end_matches(" (Wazuh Manager)").to_string()),
            "Name" => name = Some(value.to_string()),
            "Status" => status = Some(normalize_status(value)),
            "IP" => ip = Some(value.to_string()),
            "OS" => {
                os = Some(AgentOs {
                    name: Some(value.to_string()),
                    version: None,
                    platform: None,
                })
            }
            "Last Keep Alive" => last_keep_alive = Some(value.to_string()),
            _ => {}
        }
    }

    let first_line = block.lines().next().unwrap_or_default();
    let id = id.with_context(|| {
        format!("Bloque sin 'Agent ID' en la respuesta del MCP (inicia con: {first_line:?})")
    })?;
    let name =
        name.with_context(|| format!("El agente {id} no trae 'Name' en la respuesta del MCP"))?;
    let status = status
        .with_context(|| format!("El agente {id} no trae 'Status' en la respuesta del MCP"))?;

    Ok(WazuhAgent {
        id,
        name,
        ip,
        status,
        last_keep_alive,
        os,
    })
}

/// `🔴 DISCONNECTED` → `disconnected`, `⚪ NEVER CONNECTED` → `never_connected`.
/// Los valores sin etiqueta (p. ej. `disconnected`) se conservan en minúsculas.
fn normalize_status(raw: &str) -> String {
    raw.trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .trim()
        .to_ascii_lowercase()
        .replace(' ', "_")
}

fn parse_json(text: &str) -> Result<Vec<WazuhAgent>> {
    let parsed: Value =
        serde_json::from_str(text).context("La respuesta JSON del servidor MCP no es válida")?;

    let items = parsed
        .as_array()
        .or_else(|| {
            parsed
                .pointer("/data/affected_items")
                .and_then(Value::as_array)
        })
        .or_else(|| parsed.get("affected_items").and_then(Value::as_array))
        .or_else(|| parsed.get("agents").and_then(Value::as_array))
        .context(
            "La respuesta JSON del servidor MCP no contiene una lista de agentes reconocible",
        )?;

    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            serde_json::from_value::<WazuhAgent>(item.clone()).with_context(|| {
                format!("El agente #{index} de la respuesta JSON no tiene el formato esperado")
            })
        })
        .collect()
}

/// Reporte programado del Dashboard, tal como lo devuelve `get_wazuh_scheduled_reports`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ScheduledReport {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub dashboard_id: Option<String>,
    /// RFC 3339 en la zona horaria pedida.
    pub created_at: String,
    #[serde(default)]
    pub state: Option<String>,
}

/// Interpreta la lista JSON de `get_wazuh_scheduled_reports`. Un formato distinto es un error.
pub fn parse_scheduled_reports(texts: &[&str]) -> Result<Vec<ScheduledReport>> {
    let joined = texts.concat();
    let joined = joined.trim();
    if joined.is_empty() {
        bail!("El servidor MCP devolvió una respuesta vacía al listar reportes");
    }
    serde_json::from_str(joined)
        .context("La lista de reportes del servidor MCP no tiene el formato esperado (JSON)")
}

/// Extrae el PDF (recurso binario base64) y su nombre de archivo de `get_wazuh_report_pdf`.
pub fn parse_report_pdf(result: &CallToolResult, report_id: &str) -> Result<(String, Vec<u8>)> {
    let blob = result
        .content
        .iter()
        .filter_map(|content| content.as_resource())
        .find_map(|embedded| match &embedded.resource {
            ResourceContents::BlobResourceContents {
                blob, mime_type, ..
            } if mime_type
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case("application/pdf")) =>
            {
                Some(blob.as_str())
            }
            _ => None,
        })
        .context("La respuesta del MCP no incluye el PDF")?;

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(blob.trim())
        .context("El PDF del MCP no es base64 válido")?;
    if !bytes.starts_with(b"%PDF") {
        bail!("El archivo recibido del MCP no es un PDF");
    }

    let filename = result
        .content
        .iter()
        .filter_map(|content| content.as_text())
        .find_map(|text| {
            serde_json::from_str::<Value>(&text.text)
                .ok()?
                .get("filename")?
                .as_str()
                .map(sanitize_filename)
        })
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| format!("reporte_{}.pdf", sanitize_filename(report_id)));
    let filename = if filename.to_ascii_lowercase().ends_with(".pdf") {
        filename
    } else {
        format!("{filename}.pdf")
    };
    Ok((filename, bytes))
}

/// Nombre de archivo seguro para adjuntar (sin rutas ni caracteres especiales).
fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned
        .trim_matches(|c| c == '_' || c == '.')
        .chars()
        .take(150)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT_001: &str = "Agent ID: 001\nName: PC-01\nStatus: 🔴 DISCONNECTED\nIP: 10.0.0.10\nOS: Microsoft Windows 11 Pro 10.0 (x86_64)\nAgent Version: v4.7.0\nGroups: default\nLast Keep Alive: 2026-11-20T14:00:00Z\nRegistered: 2025-01-01T00:00:00Z";
    const AGENT_002: &str = "Agent ID: 002\nName: SRV-02\nStatus: ⚪ NEVER CONNECTED";

    #[test]
    fn parses_one_text_block_per_agent() {
        let agents = parse_agents(&[AGENT_001, AGENT_002]).unwrap();
        assert_eq!(agents.len(), 2);

        let a = &agents[0];
        assert_eq!(a.id, "001");
        assert_eq!(a.name, "PC-01");
        assert_eq!(a.status, "disconnected");
        assert_eq!(a.ip.as_deref(), Some("10.0.0.10"));
        assert_eq!(
            a.os.as_ref().and_then(|o| o.name.as_deref()),
            Some("Microsoft Windows 11 Pro 10.0 (x86_64)")
        );
        assert_eq!(a.last_keep_alive.as_deref(), Some("2026-11-20T14:00:00Z"));

        assert_eq!(agents[1].status, "never_connected");
        assert_eq!(agents[1].last_keep_alive, None);
    }

    #[test]
    fn strips_manager_suffix_from_agent_id() {
        let agents =
            parse_agents(&["Agent ID: 000 (Wazuh Manager)\nName: manager\nStatus: 🟢 ACTIVE"])
                .unwrap();
        assert_eq!(agents[0].id, "000");
        assert_eq!(agents[0].status, "active");
    }

    #[test]
    fn no_match_message_means_zero_agents() {
        let msg = "No Wazuh agents matching the specified criteria (status: disconnected) found matching the specified criteria.";
        assert!(parse_agents(&[msg]).unwrap().is_empty());
    }

    #[test]
    fn empty_response_is_an_error() {
        assert!(parse_agents(&[]).is_err());
        assert!(parse_agents(&["  "]).is_err());
    }

    #[test]
    fn unrecognized_text_is_an_error_not_zero_agents() {
        assert!(parse_agents(&["Respuesta inesperada del servidor"]).is_err());
        assert!(parse_agents(&[AGENT_001, "Name: sin id\nStatus: 🔴 DISCONNECTED"]).is_err());
    }

    #[test]
    fn accepts_wazuh_api_json() {
        let json = r#"{"data":{"affected_items":[{"id":"001","name":"PC-01","status":"disconnected","lastKeepAlive":"2026-11-20T14:00:00Z"}]}}"#;
        let agents = parse_agents(&[json]).unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].status, "disconnected");
    }

    #[test]
    fn json_without_agent_list_is_an_error() {
        assert!(parse_agents(&[r#"{"message":"ok"}"#]).is_err());
    }

    #[test]
    fn json_with_malformed_agent_is_an_error() {
        assert!(parse_agents(&[r#"[{"id":"001"}]"#]).is_err());
    }

    fn pdf_result(meta: &str, blob: &str, mime: &str) -> CallToolResult {
        use rmcp::model::Content;
        CallToolResult::success(vec![
            Content::text(meta),
            Content::resource(ResourceContents::BlobResourceContents {
                uri: "wazuh-report://x/y.pdf".to_string(),
                mime_type: Some(mime.to_string()),
                blob: blob.to_string(),
                meta: None,
            }),
        ])
    }

    #[test]
    fn parses_scheduled_reports_json() {
        let json = r#"[{"id":"a1","name":"TMV1 Resumen diario P3","dashboard_id":"3rw9JqIBtlu0AHLBZyop","created_at":"2026-11-29T08:15:00-06:00","state":"Shared"}]"#;
        let reports = parse_scheduled_reports(&[json]).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].dashboard_id.as_deref(),
            Some("3rw9JqIBtlu0AHLBZyop")
        );
        assert!(parse_scheduled_reports(&["[]"]).unwrap().is_empty());
    }

    #[test]
    fn malformed_report_list_is_an_error() {
        assert!(parse_scheduled_reports(&[]).is_err());
        assert!(parse_scheduled_reports(&["No reports"]).is_err());
    }

    #[test]
    fn extracts_pdf_and_safe_filename() {
        let blob = base64::engine::general_purpose::STANDARD.encode(b"%PDF-1.7 demo");
        let result = pdf_result(
            r#"{"filename":"../TMV1 Resumen P3.pdf","size_bytes":13}"#,
            &blob,
            "application/pdf",
        );
        let (name, bytes) = parse_report_pdf(&result, "a1").unwrap();
        assert_eq!(bytes, b"%PDF-1.7 demo");
        assert_eq!(name, "TMV1_Resumen_P3.pdf");
    }

    #[test]
    fn rejects_non_pdf_or_missing_blob() {
        let not_pdf = base64::engine::general_purpose::STANDARD.encode(b"hola");
        assert!(parse_report_pdf(&pdf_result("{}", &not_pdf, "application/pdf"), "a1").is_err());
        let only_text = CallToolResult::success(vec![rmcp::model::Content::text("{}")]);
        assert!(parse_report_pdf(&only_text, "a1").is_err());
    }
}
