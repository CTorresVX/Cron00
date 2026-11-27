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
}
