# ADR-002: Envío diario de los PDF de los reportes programados del Dashboard

## Estado
Aceptado

## Fecha
2026-11-30

## Contexto
El equipo de seguridad quiere recibir cada mañana, en un correo, los reportes que el Wazuh Dashboard tiene
programados (plugin Reporting).

Lo que se comprobó en el Dashboard de producción:

- Las definiciones no tienen canal de entrega (`delivery.configIds` vacío): el Dashboard no envía nada por sí mismo.
- El Dashboard **no guarda** los PDF de dashboards; el MCP 0.5.0 los genera con Chromium sin pantalla (ADR-001 de
  `mcp-server-wazuh`). Cada uno tarda ~15 s en producción.
- Hay 12 definiciones programadas: 6 "Vexi TMV1 diario" (cron 08:00, America/Mexico_City) y 6 "Daily…" (diario a las
  14:30 UTC, 08:30 en CDMX). Los dashboards de origen se identifican por UUID.

## Decisión
- Un trabajo programado (`PDF_REPORTS_SCHEDULE`) pide al MCP las instancias **del día** (zona `CRON_TIMEZONE`)
  creadas por definiciones **programadas** en formato PDF. Las ejecuciones bajo demanda no cuentan. Si una definición
  generó varias instancias, se toma la más reciente.
- `PDF_REPORTS_DASHBOARDS` filtra por UUID de dashboard; vacío = todos.
- Se envía **un correo** a `SMTP_TO` con los PDF adjuntos y una tabla (reporte, dashboard, hora, archivo, tamaño,
  SHA-256). Si los adjuntos pasan de ~17 MB, se reparten en varios correos (Gmail limita a 25 MB).
- Un PDF que falla no detiene a los demás: el correo lo indica y el ciclo termina con error en el log. Si el MCP no
  responde, se envía un aviso de fallo.
- En producción: envío a las **08:40** con `PDF_REPORTS_DASHBOARDS` vacío (los 12 reportes), porque los "Daily" se
  generan a las 08:30. Tiempo máximo del lote: `PDF_REPORTS_TIMEOUT_SECS=900`; el contenedor tiene
  `stop_grace_period: 16m` para no cortar un envío en curso.
- `--pdf-dry-run [AAAA-MM-DD]` genera los PDF sin enviar correo ni usar Vault; la fecha permite probar con los
  reportes de otro día.

## Alternativas consideradas

### Enviar a las 08:20 solo los 6 TMV1
- Correo más temprano.
- Descartada por el usuario el 2026-11-30: se quieren todos los reportes en un solo correo.

### Canales de Notifications del Dashboard
- Cada definición se enviaría sola.
- No adoptada: un correo por reporte, credenciales SMTP fuera de Vault y sin el aviso de fallo de Cron00.

### Seleccionar por hora de la definición en vez de por instancias del día
- Rechazada: lo que existe en el Dashboard son instancias; si el scheduler no corrió, no hay nada que enviar y el
  correo debe decirlo.

## Consecuencias
- `PDF_REPORTS_SCHEDULE` debe quedar **después** de la última definición programada. Si se agrega una definición a
  una hora posterior, hay que mover el envío.
- Una definición nueva solo aparece desde su primera ejecución programada.
- Con 12 reportes a ~15 s, el lote tarda ~3 minutos; el límite de 900 s deja margen para un Dashboard lento.
- El primer envío programado (2026-11-30) no salió: Vault rechazó las credenciales AppRole con que se liberó el
  servicio. Desde entonces `liberar` prueba el login antes de arrancar. Falta revisar el aspecto de los PDF en el
  primer correo real.
