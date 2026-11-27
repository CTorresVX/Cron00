//! Datos ficticios para el modo `--test-email`. No representan equipos reales.
//! Usan nombres `PRUEBA-*` e IPs del rango de documentación RFC 5737 (192.0.2.0/24).

use crate::filter::{AgentOs, WazuhAgent};
use chrono::{DateTime, Duration, Utc};

fn agent(
    id: &str,
    name: &str,
    ip: &str,
    status: &str,
    os: &str,
    last_seen: Option<DateTime<Utc>>,
) -> WazuhAgent {
    WazuhAgent {
        id: id.to_string(),
        name: name.to_string(),
        ip: Some(ip.to_string()),
        status: status.to_string(),
        last_keep_alive: last_seen.map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        os: Some(AgentOs {
            name: Some(os.to_string()),
            version: None,
            platform: None,
        }),
    }
}

/// Mezcla de casos para validar el filtro: unos superan el umbral, otros no deben aparecer.
pub fn sample_agents(now: DateTime<Utc>) -> Vec<WazuhAgent> {
    vec![
        agent(
            "901",
            "PRUEBA-PC-01",
            "192.0.2.11",
            "disconnected",
            "Microsoft Windows 11 Pro",
            Some(now - Duration::days(32)),
        ),
        agent(
            "902",
            "PRUEBA-SRV-02",
            "192.0.2.12",
            "disconnected",
            "Ubuntu",
            Some(now - Duration::days(12)),
        ),
        agent(
            "903",
            "PRUEBA-LAP-03",
            "192.0.2.13",
            "disconnected",
            "macOS",
            Some(now - Duration::days(6)),
        ),
        // No deben aparecer: menos días que el umbral por defecto, activo o sin keepalive.
        agent(
            "904",
            "PRUEBA-PC-04",
            "192.0.2.14",
            "disconnected",
            "Microsoft Windows 10 Pro",
            Some(now - Duration::days(2)),
        ),
        agent(
            "905",
            "PRUEBA-SRV-05",
            "192.0.2.15",
            "active",
            "Debian",
            Some(now - Duration::days(40)),
        ),
        agent(
            "906",
            "PRUEBA-PC-06",
            "192.0.2.16",
            "never_connected",
            "Microsoft Windows 11 Pro",
            None,
        ),
        // Valida el escape HTML en el correo (OWASP A03).
        agent(
            "907",
            "<b>PRUEBA</b>&\"xss\"",
            "192.0.2.17",
            "disconnected",
            "Linux",
            Some(now - Duration::days(9)),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::filter_disconnected_agents;

    #[test]
    fn sample_yields_expected_matches_with_default_threshold() {
        let now = Utc::now();
        let filtered = filter_disconnected_agents(sample_agents(now), now, 5);
        let ids: Vec<&str> = filtered.iter().map(|i| i.agent.id.as_str()).collect();
        assert_eq!(ids, vec!["901", "902", "907", "903"]);
    }
}
