# Despliegue manual en el servidor

El proyecto se empaqueta en tu equipo Windows, se copia al servidor Debian y se compila y ejecuta ahí con Docker.
La configuración de Google, Vault y la operación diaria están en [OPERACION.md](OPERACION.md); esta guía solo cubre
**cómo llevar el código al servidor y arrancarlo**.

| Dónde | Herramienta | Qué hace |
|-------|-------------|----------|
| Tu equipo (Windows) | `scripts\empaquetar.ps1` | Genera `dist\cron00-AAAAMMDD-HHMM.tar.gz` y su `.sha256` |
| Servidor (Debian) | `scripts/desplegar.sh` | Verifica requisitos, crea certificados, compila, prueba y libera |

La carpeta de instalación puede ser cualquiera (por ejemplo `/opt/cron00` o `/var/ossec/docker/ballena/cron00`).
Los comandos de esta guía la toman de la variable `DESTINO`:

```bash
DESTINO=/opt/cron00        # cámbiala por tu carpeta
```

---

## A. Empaquetar (en tu equipo)

En PowerShell, dentro de `D:\Proyectos\Cron00`:

```powershell
.\scripts\empaquetar.ps1
```

El paquete incluye el estado **actual** de la carpeta (también cambios sin commit). Sale con saltos de línea de Linux y
**no** incluye `target/`, `.env`, `vault-certs/`, `backups/`, `.github/` ni `.vscode/`. El script se detiene si detecta
algún secreto (`.env`, llaves o certificados) dentro del paquete.

Copia el paquete y su suma al servidor (cambia usuario, servidor y nombre del archivo):

```powershell
scp dist\cron00-AAAAMMDD-HHMM.tar.gz dist\cron00-AAAAMMDD-HHMM.tar.gz.sha256 usuario@servidor:/tmp/
```

---

## B. Primera instalación (en el servidor)

### B.1 Verificar y extraer el paquete

```bash
cd /tmp
sha256sum -c cron00-AAAAMMDD-HHMM.tar.gz.sha256      # debe decir: OK

sudo mkdir -p "$DESTINO" && sudo chown "$USER": "$DESTINO"
tar xzf /tmp/cron00-AAAAMMDD-HHMM.tar.gz --strip-components=1 -C "$DESTINO"
cd "$DESTINO"
```

`--strip-components=1` extrae el contenido directamente en `$DESTINO`, sin crear una subcarpeta `cron00/`.

### B.2 Preparar (una sola vez)

| Paso | Comando / referencia |
|------|----------------------|
| 1. Cuenta de Google y contraseña de aplicación | [OPERACION.md, sección 2](OPERACION.md#2-configurar-la-cuenta-de-google) |
| 2. Acceso a las imágenes endurecidas | `docker login dhi.io` |
| 3. Certificados de Vault | `bash scripts/desplegar.sh certificados` y después mueve `vault-certs/ca.key` fuera del servidor |
| 4. Levantar, inicializar y desbloquear Vault | [OPERACION.md, sección 5](OPERACION.md#5-levantar-e-inicializar-vault) |
| 5. Guardar la contraseña de Google y crear el AppRole | [OPERACION.md, sección 6](OPERACION.md#6-guardar-la-contraseña-de-google-en-vault-y-crear-el-approle) |
| 6. Configuración no sensible | `cp .env.example .env && chmod 600 .env && nano .env` ([sección 7](OPERACION.md#7-configuración-no-sensible-env)). `MCP_URL` debe ser `http://host.docker.internal:8080/mcp` |
| 7. Memoria y swap | Nada que hacer si `verificar` marca la sección **Memoria (swap)** en verde. Si no, [OPERACION.md, 1.1](OPERACION.md#11-memoria-y-swap) |

Al terminar el paso 5 quedan exportados `VAULT_ROLE_ID` y `VAULT_SECRET_ID` en tu sesión. **No cierres la terminal**
hasta liberar el servicio (B.3), o vuelve a exportarlos. Guárdalos en tu gestor de contraseñas; cuándo se necesitan:
[OPERACION.md, 6.3](OPERACION.md#63-obtener-role_id-y-secret_id-y-cerrar-la-sesión-de-administrador).

### B.3 Verificar, probar y liberar

```bash
bash scripts/desplegar.sh verificar     # debe terminar en "Todo listo."
bash scripts/desplegar.sh construir     # compila la imagen (varios minutos la primera vez)
bash scripts/desplegar.sh dry-run       # consulta real al MCP; NO envía correo
bash scripts/desplegar.sh pdf-dry-run   # PDFs programados de hoy vía MCP; NO envía correo
                                        # (con fecha: pdf-dry-run 2026-11-29, para probar con los de otro día)
bash scripts/desplegar.sh test-email    # correo [PRUEBA] con datos ficticios a SMTP_TEST_TO
bash scripts/desplegar.sh liberar       # deja el servicio programado corriendo
```

Antes de pasar al siguiente comando, revisa:

| Comando | Resultado esperado | Si no |
|---------|--------------------|-------|
| `verificar` | `Todo listo.` | Corrige cada `✖`; el mensaje dice qué hacer |
| `construir` | Termina sin errores | Revisa la sesión en `dhi.io` y la salida a Internet |
| `dry-run` | `Evaluación de agentes completada agentes_recibidos=N …`, la lista de equipos y `Dry-run completado` | **No liberes.** Ver [OPERACION.md, 8.2](OPERACION.md#82-pruebas-antes-de-liberar) y la sección 10 |
| `pdf-dry-run` | `Reportes programados del día encontrados=N`, una línea por PDF con SHA-256 y `PDF dry-run completado` | Ver [OPERACION.md, 9.12](OPERACION.md#912-reportes-pdf-programados-del-dashboard). Requiere el MCP >= 0.5.0 (sección E) |
| `test-email` | Llega a `SMTP_TEST_TO` el correo `[PRUEBA]` con 4 equipos (901, 902, 907, 903) | Ver errores de Google en [OPERACION.md, sección 10](OPERACION.md#10-solución-de-problemas) |
| `liberar` | `Servicio liberado` y `Scheduler activo` en el log | Revisa el log que muestra el comando |

Opcional: `bash scripts/desplegar.sh run-once` envía en ese momento el reporte real a `SMTP_TO`. Una vez liberado
el servicio, `run-once` y `test-email` ya no necesitan `VAULT_ROLE_ID`/`VAULT_SECRET_ID` en la sesión: se ejecutan
dentro del contenedor en marcha.

---

## C. Actualizar a una versión nueva

0. **Si la versión nueva requiere un MCP más reciente** (por ejemplo, los reportes PDF requieren 0.5.0), actualiza
   primero el MCP (sección E).
1. En tu equipo: `.\scripts\empaquetar.ps1` y copia el paquete con `scp` (sección A).
2. En el servidor:

```bash
cd /tmp && sha256sum -c cron00-AAAAMMDD-HHMM.tar.gz.sha256

cd "$DESTINO"
rm -rf src scripts docs                                                      # se reemplazan completos
tar xzf /tmp/cron00-AAAAMMDD-HHMM.tar.gz --strip-components=1 -C "$DESTINO"  # conserva .env y vault-certs/

# Ejecuta estas dos líneas UNA POR UNA y escribe o pega el valor cuando lo pida. Si las pegas junto con
# otras líneas, `read` toma la línea siguiente como valor y Vault rechaza el login (HTTP 400).
read -s -p 'VAULT_ROLE_ID: ' VAULT_ROLE_ID; echo; export VAULT_ROLE_ID       # desde tu gestor de contraseñas
read -s -p 'VAULT_SECRET_ID: ' VAULT_SECRET_ID; echo; export VAULT_SECRET_ID
# ¿No los tienes o Vault los rechaza? bash scripts/desplegar.sh renovar-credenciales (OPERACION.md, 6.4)

bash scripts/desplegar.sh verificar
bash scripts/desplegar.sh construir
bash scripts/desplegar.sh dry-run
bash scripts/desplegar.sh pdf-dry-run     # antes de que corra el Dashboard hoy: pdf-dry-run AAAA-MM-DD (otro día)
bash scripts/desplegar.sh test-email      # prueba la imagen NUEVA (por eso requiere VAULT_*)
bash scripts/desplegar.sh liberar
```

Revisa además:

- **Si cambió `.env.example`:** compara con tu `.env` (`diff .env.example .env`) y agrega las variables nuevas.
- **Si cambió la sección `vault` de `docker-compose.yml`** (imagen, configuración o límites de memoria): aplica el
  cambio con `docker compose up -d vault` y **desbloquea Vault** ([OPERACION.md, 9.7](OPERACION.md#97-después-de-reiniciar-el-servidor-o-vault)).
  Para ver si cambió: `docker compose --dry-run up -d vault` muestra `Recreate` si el contenedor cambiaría.
- **Primera actualización con protección de swap** (`mem_limit`/`memswap_limit`): recrea Vault como se indica arriba;
  `liberar` recrea el reporteador. Después, `verificar` debe mostrar ambos contenedores con "no puede usar swap".

---

## D. Después de liberar

```bash
bash scripts/desplegar.sh estado        # contenedores, Vault y mensajes clave de las últimas 24 h
```

- Después de **cada reinicio del servidor**, Vault queda sellado: desbloquéalo
  ([OPERACION.md, 9.7](OPERACION.md#97-después-de-reiniciar-el-servidor-o-vault)). `verificar` y `estado` lo detectan.
- El resto de la operación (cambiar horario o destinatarios, rotar contraseñas, respaldos, errores) está en
  [OPERACION.md, sección 9](OPERACION.md#9-operación-diaria).

---

## E. Actualizar el MCP (mcp-server-wazuh)

El MCP es un servicio separado (`D:\Proyectos\mcp-server-wazuh`, con su propio compose en el servidor).

| Versión | Cambio |
|---------|--------|
| 0.4.0 | Herramientas de reportes PDF; la imagen **ya no guarda el `.env`** (variables `WAZUH_DASHBOARD_*`) |
| 0.4.1 | Lee los reportes en el formato del Wazuh Dashboard (`_id`/`_source`) |
| 0.5.0 | **Genera los PDF con Chromium sin pantalla** (el Dashboard no los guarda). Imagen de ~1 GB |

En tu equipo, cada paquete está en `D:\Proyectos\mcp-server-wazuh\dist\mcp-server-wazuh-vX.Y.Z-deploy\` (imagen
`.tar.gz`, `docker-compose.yml`, `.env.example`, `README-DEPLOY.md`, `SHA256SUMS`). Cópialo al servidor:

```powershell
scp -r D:\Proyectos\mcp-server-wazuh\dist\mcp-server-wazuh-v0.5.0-deploy usuario@servidor:/tmp/
```

En el servidor (revisa antes el espacio libre: `df -h /var/lib/docker`; la 0.5.0 necesita ~1.5 GB durante la carga):

```bash
cd /tmp/mcp-server-wazuh-v0.5.0-deploy && sha256sum -c SHA256SUMS
docker load -i mcp-server-wazuh-0.5.0-image.tar.gz && rm -f mcp-server-wazuh-0.5.0-image.tar.gz

cd <carpeta-del-mcp>     # la que tiene su docker-compose.yml y .env
sed -i -E 's#mcp-server-wazuh:[0-9.]+#mcp-server-wazuh:0.5.0#' docker-compose.yml
docker compose up -d
docker compose logs --tail 20 mcp-server
```

- `WAZUH_DASHBOARD_URL` es la URL del Wazuh Dashboard **vista desde el contenedor del MCP**. Usa la **IP** (por
  ejemplo, `https://192.0.2.10`, la IP de tu Wazuh): los contenedores no leen el `/etc/hosts` del servidor, así que un nombre que
  solo existe ahí no se resuelve. Lo mismo para `WAZUH_API_HOST` y `WAZUH_INDEXER_HOST`. Sin usuario propio se usan
  las credenciales del indexer; recomendado: un usuario del Dashboard de **solo lectura** que vea los reportes.
- Comprueba desde la carpeta de Cron00: `bash scripts/desplegar.sh pdf-dry-run`.
- Cuando funcione, borra las imágenes anteriores (`docker images | grep mcp-server-wazuh` y `docker image rm` de todas menos la 0.5.0). Las **0.3.0** llevan
  dentro el `.env` con las credenciales de Wazuh: bórralas siempre, junto con su `.tar`.
