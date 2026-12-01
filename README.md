# Wazuh Disconnected Reporter (Rust + MCP HTTP + HashiCorp Vault)

Hace dos envíos diarios por correo a `SMTP_TO`:

| Hora (por defecto) | Envío | Origen |
|--------------------|-------|--------|
| **08:00** | Equipos con **>= 5 días desconectados** de Wazuh | Herramienta MCP `get_wazuh_agents` |
| **08:20** (producción: 08:40) | **PDFs de los reportes programados** del Wazuh Dashboard generados ese día, en un solo correo | Herramientas MCP `get_wazuh_scheduled_reports` y `get_wazuh_report_pdf` (MCP >= 0.5.0, genera el PDF con Chromium) |

Agente en Rust alineado con **NIST (SP 800-53 / SSDF SP 800-218)** y **OWASP (ASVS / Secrets Management)**. Habla con Wazuh solo a través de [`mcp-server-wazuh`](https://github.com/CTorresVX/mcp-server-wazuh) (fork propio, 0.5.0 o superior), un servicio independiente en el mismo servidor (puerto 8080), por **MCP Streamable HTTP** (`rmcp`). Lee las credenciales SMTP en memoria desde **HashiCorp Vault** y envía por **Google (Gmail / Google Workspace)** con STARTTLS.

## Controles de seguridad (NIST & OWASP)

- **Zero-Secrets-on-Disk (OWASP Secrets Management / NIST IA-5, SC-28):** El reporteador no guarda contraseñas en `.env`, `docker-compose.yml` ni en el código fuente. Su única credencial (la cuenta de Google para SMTP) reside en **HashiCorp Vault (KV v2)** y se consulta en cada ciclo, lo que permite rotarla sin reiniciar. Las credenciales de Wazuh son responsabilidad del MCP. *Excepción conocida:* el `VAULT_SECRET_ID` del AppRole queda en la configuración del contenedor (visible con `docker inspect` para `root`/`docker`) y solo permite leer esa credencial; se rota cada 90 días ([docs/OPERACION.md](docs/OPERACION.md), 6.3 y 9.6).
- **Protección en memoria (CWE-316):** Las credenciales se envuelven en `secrecy::SecretString` (con `zeroize`) para evitar su exposición en logs y limpiar la memoria RAM al finalizar. Vault corre con `disable_mlock` (muchos hosts no permiten mlock); en compensación, ni Vault ni el reporteador pueden usar swap (`memswap_limit` = `mem_limit`), así sus secretos en memoria no llegan al disco ([docs/OPERACION.md](docs/OPERACION.md), 1.1).
- **MCP desacoplado (NIST AC-6 / SC-7):** El servidor MCP es un servicio autónomo y guarda las credenciales de Wazuh en su propio `.env`. El reporteador no las conoce: solo envía al MCP la solicitud de qué ejecutar.
- **TLS por defecto (OWASP A02 / NIST SC-8):** `VAULT_VERIFY_TLS=true` con CA interna (`VAULT_CACERT`) y `STARTTLS` hacia `smtp.gmail.com`. El tráfico al MCP es HTTP local dentro del mismo host. Si `MCP_URL` apunta a un host remoto sin TLS, el agente lo registra como advertencia (`MCP_VERIFY_TLS` aplica si usas `https://`).
- **Fallo seguro (fail-closed):** si la respuesta del MCP no tiene el formato esperado, el ciclo falla en lugar de reportar "no hay equipos". Las variables de verificación TLS solo aceptan `true`/`false`; un valor ambiguo detiene el arranque en vez de desactivar la verificación.
- **Sanitización de salida (OWASP A03 / XSS):** Los nombres, IPs y sistemas operativos de agentes se escapan antes de renderizar la tabla HTML del correo.
- **Contenedor Hardened (NIST AC-6):** Runtime con Docker Hardened Image (`dhi.io/rust:1-debian13`, usuario no-root `UID 65532`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true` y límites de memoria. Vault corre sin capacidades adicionales.

## Arquitectura

```
                                mismo servidor (Docker)
┌──────────────────────────────────────────────────────────────────────────────────┐
│ wazuh-reporter ──HTTP host.docker.internal:8080/mcp──▶ mcp-server-wazuh:0.5.0     │──HTTPS──▶ Wazuh API / Indexer / Dashboard
│  (compose propio)                                       (compose propio, siempre   │
│   └─ Vault: solo SMTP                                    arriba, .env con creds)   │
└──────────────────────────────────────────────────────────────────────────────────┘
```

- `mcp-server-wazuh` es un servicio separado, con su propio `docker compose` y su propio ciclo de vida. Siempre está
  arriba y su `.env` guarda las credenciales de Wazuh. **Toda la autenticación con Wazuh vive del lado del MCP.**
- El reporteador no lanza, monta, configura ni declara dependencia (`depends_on`) del MCP. En cada ciclo le pide que
  ejecute `get_wazuh_agents` (`status=disconnected`) por MCP Streamable HTTP. Si el MCP no responde, ese ciclo
  falla, queda en el log y el siguiente vuelve a intentarlo.
- Para los PDFs, el MCP inicia sesión en el Wazuh Dashboard, lista las instancias del plugin **Reporting** generadas
  hoy por definiciones **programadas** de los dashboards de `PDF_REPORTS_DASHBOARDS` (vacío = todos) y genera cada
  PDF con Chromium sin pantalla (el Dashboard no los guarda). Las
  credenciales del Dashboard viven en el `.env` del MCP (`WAZUH_DASHBOARD_URL`, `WAZUH_DASHBOARD_USERNAME`,
  `WAZUH_DASHBOARD_PASSWORD`).

### Conectividad con el MCP (puerto 8080)

El contenedor del MCP publica `0.0.0.0:8080->8080/tcp`. El reporteador lo alcanza en
`http://host.docker.internal:8080/mcp` gracias a `extra_hosts: host.docker.internal:host-gateway` en
`docker-compose.yml`. Este valor es el predeterminado de `MCP_URL`, así que no hay que configurar nada más.

> **Exposición:** `0.0.0.0:8080` deja el MCP accesible desde cualquier equipo que llegue al servidor, y el MCP no
> tiene autenticación propia. Docker publica sus puertos por iptables y **se salta `ufw`**. Para restringirlo, filtra
> en la cadena `DOCKER-USER`, o bien deja de publicar el puerto y conecta ambos compose a una red Docker compartida
> (en ese caso, `MCP_URL=http://<servicio-mcp>:8080/mcp`).

Si ejecutas el reporteador fuera de Docker, usa `MCP_URL=http://127.0.0.1:8080/mcp` (el valor por defecto del binario).

Decisiones de diseño: [ADR-001, Wazuh solo vía MCP](docs/decisions/ADR-001-acceso-a-wazuh-solo-via-mcp.md) y
[ADR-002, envío diario de PDFs](docs/decisions/ADR-002-envio-diario-de-pdfs-programados.md).

## Puesta en marcha

**Despliegue manual al servidor:** empaqueta con `scripts\empaquetar.ps1` y despliega con `scripts/desplegar.sh`
siguiendo **[docs/DESPLIEGUE.md](docs/DESPLIEGUE.md)**.

La guía completa paso a paso está en **[docs/OPERACION.md](docs/OPERACION.md)**. Cubre la configuración de Google,
Vault, el arranque, las pruebas, la operación diaria y la solución de problemas. Resumen:

1. **Google:** activa la verificación en dos pasos en la cuenta remitente y crea una **contraseña de aplicación**.
2. **Certificados:** `bash scripts/desplegar.sh certificados` crea la CA interna y el certificado de Vault en `vault-certs/`.
3. **Vault:** `docker compose up -d vault`, inicialízalo y desbloquéalo. Guarda `smtp_username` y `smtp_password` en
   `secret/wazuh-reporter`, y crea el AppRole de solo lectura.
4. **`.env`:** copia `.env.example` y ajusta `SMTP_FROM`, `SMTP_TO` y `SMTP_TEST_TO` (`SMTP_HOST=smtp.gmail.com`, puerto 587).
5. **Probar:** `bash scripts/desplegar.sh verificar`, `construir`, `dry-run` y `test-email`.
6. **Liberar:** `bash scripts/desplegar.sh liberar`. Después, `run-once`, `pdf-run-once` y `test-email` funcionan sin
   tokens en la sesión. Si no tienes `VAULT_ROLE_ID`/`VAULT_SECRET_ID`: `renovar-credenciales` (OPERACION.md, 6.4).

### Avisos y calidad

- **Si falla la consulta al MCP**, se envía a `SMTP_TO` un correo "FALLÓ" con la causa. Si fallan Vault o Google no
  hay forma de avisar por correo: solo queda en el log (ver [docs/OPERACION.md](docs/OPERACION.md), 9.1).
- **Si llegan 500 agentes** (el máximo que se pide al MCP), el correo advierte que el reporte puede estar incompleto.
- **Reportes PDF:** un solo correo con todos los PDFs del día, una tabla con dashboard, hora y **SHA-256** de cada
  archivo y la lista de los que no se pudieron generar. Si superan ~17 MB se envían en varias partes (límite de
  Gmail). Si no hubo reportes ese día, igual llega un correo que lo indica.
- Las fechas del correo y la hora de los logs se muestran en la zona horaria de `CRON_TIMEZONE` (con su desfase, por ejemplo `-06:00`).
- `docker stop` espera a que termine el ciclo en curso (`stop_grace_period: 16m`). Los dos trabajos nunca corren a la vez.
- **CI (GitHub Actions):** en cada push se ejecutan `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` y
  `cargo audit`. `cargo audit` también corre cada lunes para detectar vulnerabilidades nuevas.

### Modos de ejecución

| Argumento | Qué hace |
|-----------|----------|
| *(ninguno)* | Servicio programado: equipos desconectados (`CRON_SCHEDULE`, 8:00) y PDFs (`PDF_REPORTS_SCHEDULE`, 8:20; producción 8:40) |
| `--dry-run` | Consulta el MCP real e imprime el reporte; no envía correo ni usa Vault |
| `--test-email` | Envía un correo `[PRUEBA]` con datos ficticios a `SMTP_TEST_TO` (o a `SMTP_TO` si está vacío); no consulta el MCP |
| `--run-once` | Ejecuta una vez el reporte real (MCP + correo a `SMTP_TO`) y termina |
| `--pdf-dry-run [AAAA-MM-DD]` | Busca y genera vía MCP los PDFs programados de hoy (o de esa fecha) e imprime el resumen; no envía correo ni usa Vault |
| `--pdf-run-once` | Envía una vez los PDFs programados de hoy a `SMTP_TO` y termina |
| `--help` | Muestra la ayuda |
