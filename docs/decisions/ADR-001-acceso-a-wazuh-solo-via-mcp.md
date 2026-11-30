# ADR-001: Acceder a Wazuh solo a través de mcp-server-wazuh por HTTP

## Estado
Aceptado

## Fecha
2026-11-29

## Contexto
Cron00 envía por correo datos que vienen de Wazuh: los equipos desconectados (API del manager) y los PDF de los
reportes programados (Wazuh Dashboard). Para traerlos se necesitan credenciales de la API, del indexer y del
Dashboard.

En el mismo servidor ya corre `mcp-server-wazuh` (fork propio) como servicio Docker separado, en el puerto 8080, y
se usa también para otras consultas a Wazuh.

## Decisión
- Cron00 **no tiene credenciales de Wazuh** ni habla con Wazuh directamente. Pide todo al MCP por MCP Streamable
  HTTP (`MCP_URL`, por defecto `http://host.docker.internal:8080/mcp`) con el SDK `rmcp`.
- Cada dato nuevo de Wazuh se implementa como **herramienta del MCP** y Cron00 solo la invoca. Hoy usa
  `get_wazuh_agents`, `get_wazuh_scheduled_reports` y `get_wazuh_report_pdf`.
- Si la respuesta del MCP no tiene el formato esperado, el ciclo falla (no se interpreta como "no hay datos") y se
  envía un aviso de fallo.
- Las únicas credenciales de Cron00 (la cuenta de Google para SMTP) viven en Vault.

## Alternativas consideradas

### Llamar a las API de Wazuh desde Cron00
- Más simple para un solo dato.
- Rechazada: duplicaría las credenciales de Wazuh en dos servicios y la lógica de acceso en dos lugares.

### MCP por stdio (proceso hijo dentro del contenedor de Cron00)
- Sin puerto de red.
- Rechazada: el MCP tendría que vivir en la imagen de Cron00 junto con sus credenciales, y ya existe como servicio.

## Consecuencias
- Cron00 depende de la versión del MCP: los PDF requieren la **0.5.0 o superior**. `scripts/desplegar.sh verificar`
  muestra la imagen del MCP en el puerto 8080.
- Los contenedores no leen el `/etc/hosts` del servidor: en el `.env` del MCP se usa la IP de Wazuh, no el nombre.
- Un cambio en Wazuh (nueva versión del Dashboard o de la API) se corrige en el MCP, sin tocar Cron00.
- El tráfico Cron00 → MCP es HTTP sin TLS dentro del mismo host; si `MCP_URL` apunta a otro host sin TLS, Cron00 lo
  advierte en el log.
