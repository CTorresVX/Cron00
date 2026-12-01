//! Hora de los logs en la zona del servicio (CRON_TIMEZONE) en lugar de UTC.
//!
//! Se usa chrono-tz (zonas compiladas en el binario): la imagen no necesita tzdata ni la variable TZ.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

/// Zona por defecto, la misma que `Config` usa para CRON_TIMEZONE.
const DEFAULT_TZ: Tz = chrono_tz::America::Mexico_City;

/// Marca de tiempo de cada línea de log en una zona horaria fija.
pub struct LocalTimer(pub Tz);

impl FormatTime for LocalTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", format_at(Utc::now(), self.0))
    }
}

/// `2026-12-01T08:00:00.123456-06:00`: hora local con su desfase, para que no haya ambigüedad.
fn format_at(now: DateTime<Utc>, tz: Tz) -> String {
    now.with_timezone(&tz)
        .format("%Y-%m-%dT%H:%M:%S%.6f%:z")
        .to_string()
}

/// Zona de los logs: CRON_TIMEZONE si es válida. Se lee antes de cargar `Config` para que todos los
/// mensajes (también los de arranque) usen la misma hora. Si CRON_TIMEZONE no es válida se usa UTC;
/// `Config::from_env` reporta el error después.
pub fn log_timezone() -> Tz {
    match std::env::var("CRON_TIMEZONE") {
        Ok(value) => value.trim().parse().unwrap_or(Tz::UTC),
        Err(_) => DEFAULT_TZ,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn formats_local_time_with_offset() {
        let now = Utc.with_ymd_and_hms(2026, 11, 30, 14, 0, 0).unwrap();
        assert_eq!(
            format_at(now, chrono_tz::America::Mexico_City),
            "2026-11-30T08:00:00.000000-06:00"
        );
        assert_eq!(format_at(now, Tz::UTC), "2026-11-30T14:00:00.000000+00:00");
    }
}
