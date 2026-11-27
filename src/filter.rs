use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WazuhAgent {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(rename = "lastKeepAlive", default)]
    pub last_keep_alive: Option<String>,
    #[serde(default)]
    pub os: Option<AgentOs>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AgentOs {
    pub name: Option<String>,
    pub version: Option<String>,
    pub platform: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DisconnectedAgentReportItem {
    pub agent: WazuhAgent,
    pub days_disconnected: i64,
    pub last_seen_utc: DateTime<Utc>,
}

/// Filtra agentes con estado `disconnected` cuyo `lastKeepAlive` tenga al menos `min_days` días.
pub fn filter_disconnected_agents(
    agents: Vec<WazuhAgent>,
    now: DateTime<Utc>,
    min_days: i64,
) -> Vec<DisconnectedAgentReportItem> {
    let threshold = Duration::days(min_days);
    let mut result = Vec::new();

    for agent in agents {
        if !agent.status.eq_ignore_ascii_case("disconnected") {
            continue;
        }
        // Un agente desconectado sin fecha legible no puede evaluarse: se avisa en el log en lugar
        // de omitirlo en silencio (puede indicar un cambio de formato en el MCP).
        let Some(ref raw_ts) = agent.last_keep_alive else {
            warn!(agent_id = %agent.id, "Agente desconectado sin 'Last Keep Alive'; se omite del reporte");
            continue;
        };
        let Some(last_seen) = parse_wazuh_timestamp(raw_ts) else {
            warn!(agent_id = %agent.id, valor = %raw_ts, "Formato de 'Last Keep Alive' no reconocido; se omite del reporte");
            continue;
        };

        let elapsed = now.signed_duration_since(last_seen);
        if elapsed >= threshold {
            result.push(DisconnectedAgentReportItem {
                agent,
                days_disconnected: elapsed.num_days(),
                last_seen_utc: last_seen,
            });
        }
    }

    // De más a menos días desconectado
    result.sort_by_key(|item| std::cmp::Reverse(item.days_disconnected));
    result
}

/// Parsea timestamps de Wazuh (RFC 3339 o formato `"YYYY-MM-DD HH:MM:SS"` en UTC).
pub fn parse_wazuh_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_agent(id: &str, status: &str, last_keep_alive: Option<&str>) -> WazuhAgent {
        WazuhAgent {
            id: id.to_string(),
            name: format!("host-{id}"),
            ip: Some("10.0.0.10".to_string()),
            status: status.to_string(),
            last_keep_alive: last_keep_alive.map(ToString::to_string),
            os: None,
        }
    }

    #[test]
    fn filters_only_disconnected_agents_at_or_above_threshold() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 14, 0, 0).unwrap();
        let agents = vec![
            sample_agent("001", "active", Some("2026-11-10T14:00:00Z")),
            sample_agent("002", "disconnected", Some("2026-11-22T14:00:00Z")), // 4 días
            sample_agent("003", "disconnected", Some("2026-11-21T14:00:00Z")), // 5 días exactos
            sample_agent("004", "disconnected", Some("2026-11-15 10:00:00")),  // 11 días
            sample_agent("005", "never_connected", None),
        ];

        let filtered = filter_disconnected_agents(agents, now, 5);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].agent.id, "004");
        assert_eq!(filtered[0].days_disconnected, 11);
        assert_eq!(filtered[1].agent.id, "003");
        assert_eq!(filtered[1].days_disconnected, 5);
    }
}
