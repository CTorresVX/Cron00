# Wazuh Disconnected Reporter (Rust + MCP HTTP + HashiCorp Vault)

Agente en Rust alineado con **NIST (SP 800-53 / SSDF SP 800-218)** y **OWASP (ASVS / Secrets Management)** que se conecta diariamente a las **8:00 AM** con un servidor [`mcp-server-wazuh`](https://github.com/gbrigandi/mcp-server-wazuh) **independiente que corre en el mismo servidor (puerto 8080)**, usando el SDK oficial de MCP (`rmcp`) por **HTTP (MCP Streamable HTTP)**. Obtiene las credenciales SMTP en memoria desde **HashiCorp Vault**, filtra los equipos con **>= 5 días desconectados** y envía el reporte por **SMTP**.

## Controles de seguridad (NIST & OWASP)

- **Zero-Secrets-on-Disk (OWASP Secrets Management / NIST IA-5, SC-28):** Ninguna contraseña se guarda en `.env`, `docker-compose.yml` ni en el código fuente. Todas residen en **HashiCorp Vault (KV v2)** y se consultan dinámicamente en cada ciclo (soportando rotación sin reinicio).
- **Protección en memoria (CWE-316):** Las credenciales se envuelven en `secrecy::SecretString` (con `zeroize`) para evitar su exposición en logs y limpiar la memoria RAM al finalizar.
- **MCP desacoplado (NIST AC-6 / SC-7):** El servidor MCP es un servicio autónomo y guarda las credenciales de Wazuh en su propio `.env`. El reporteador no las conoce: solo envía al MCP la solicitud de qué ejecutar.
- **TLS por defecto (OWASP A02 / NIST SC-8):** `VAULT_VERIFY_TLS=true` y `STARTTLS` en SMTP. El tráfico al MCP es HTTP local dentro del mismo host. Si `MCP_URL` apunta a un host remoto sin TLS, el agente lo registra como advertencia (`MCP_VERIFY_TLS` aplica si usas `https://`).
- **Sanitización de salida (OWASP A03 / XSS):** Los nombres, IPs y sistemas operativos de agentes se escapan antes de renderizar la tabla HTML del correo.
- **Contenedor Hardened (NIST AC-6):** Runtime con Docker Hardened Image (`dhi.io/rust:1-debian13`, usuario no-root `UID 65532`), `read_only: true`, `cap_drop: [ALL]` y `no-new-privileges:true`.

## Arquitectura

```
                                mismo servidor (Docker)
┌──────────────────────────────────────────────────────────────────────────────────┐
│ wazuh-reporter ──HTTP host.docker.internal:8080/mcp──▶ mcp-server-wazuh:0.3.0     │──HTTPS──▶ Wazuh API / Indexer
│  (compose propio)                                       (compose propio, siempre   │
│   └─ Vault: solo SMTP                                    arriba, .env con creds)   │
└──────────────────────────────────────────────────────────────────────────────────┘
```

- `mcp-server-wazuh` es un servicio separado, con su propio `docker compose` y su propio ciclo de vida. Siempre está
  arriba y su `.env` guarda las credenciales de Wazuh. **Toda la autenticación con Wazuh vive del lado del MCP.**
- El reporteador no lanza, monta, configura ni declara dependencia (`depends_on`) del MCP. En cada ciclo le pide que
  ejecute `get_wazuh_agents` (`status=disconnected`) por MCP Streamable HTTP. Si el MCP no responde, ese ciclo
  falla, queda en el log y el siguiente vuelve a intentarlo.

### Conectividad con el MCP (puerto 8080)

El contenedor del MCP publica `0.0.0.0:8080->8080/tcp`. El reporteador lo alcanza en
`http://host.docker.internal:8080/mcp` gracias a `extra_hosts: host.docker.internal:host-gateway` en
`docker-compose.yml`. Este valor es el predeterminado de `MCP_URL`, así que no hay que configurar nada más.

> **Exposición:** `0.0.0.0:8080` deja el MCP accesible desde cualquier equipo que llegue al servidor, y el MCP no
> tiene autenticación propia. Docker publica sus puertos por iptables y **se salta `ufw`**. Para restringirlo, filtra
> en la cadena `DOCKER-USER`, o bien deja de publicar el puerto y conecta ambos compose a una red Docker compartida
> (en ese caso, `MCP_URL=http://<servicio-mcp>:8080/mcp`).

Si ejecutas el reporteador fuera de Docker, usa `MCP_URL=http://127.0.0.1:8080/mcp` (el valor por defecto del binario).

## Despliegue en Docker (Debian + Vault)

1. **Autentica DHI** en el servidor Debian:
   ```bash
   docker login dhi.io
   ```

2. **Prepara certificados TLS para Vault** en `./vault-certs/` (`vault.crt` y `vault.key`) y verifica que el MCP esté escuchando en el puerto 8080 y que el contenedor lo alcance (ver *Conectividad con el MCP*).

3. **Levanta Vault e inicialízalo**:
   ```bash
   docker compose up -d vault
   docker exec -it wazuh-vault vault operator init
   # Desbloquea (unseal) con tus llaves y autentícate en sesión interactiva
   ```

4. **Carga los secretos en Vault (KV v2)** de forma interactiva (sin dejar contraseñas en archivos ni en el historial):
   ```bash
   docker exec -it wazuh-vault vault secrets enable -path=secret kv-v2
   docker exec -it wazuh-vault vault kv put secret/wazuh-reporter \
     smtp_username="alertas@ejemplo.com" \
     smtp_password="$(read -s -p 'SMTP Password: ' s && echo "$s")"
   ```

5. **Habilita AppRole** en Vault con una política de solo lectura sobre `secret/data/wazuh-reporter` y exporta `VAULT_ROLE_ID` y `VAULT_SECRET_ID` en la sesión del servidor / servicio systemd al levantar el agente:
   ```bash
   export VAULT_ROLE_ID="..."
   export VAULT_SECRET_ID="..."
   docker compose up -d --build wazuh-reporter
   ```
