# Guía de configuración, arranque y operación

Esta guía lleva el reporteador desde cero hasta producción en el servidor Debian donde ya corre
`mcp-server-wazuh`, con envío de correo por **Google (Gmail o Google Workspace)**.

Todos los comandos se ejecutan en el servidor, dentro de la carpeta de instalación del proyecto (por ejemplo
`/opt/cron00`), salvo que se indique otra cosa. Cómo llevar el código al servidor está en [DESPLIEGUE.md](DESPLIEGUE.md).

Las tareas habituales se hacen con `bash scripts/desplegar.sh <comando>` (`verificar`, `certificados`, `construir`,
`dry-run`, `pdf-dry-run`, `test-email`, `run-once`, `pdf-run-once`, `liberar`, `renovar-credenciales`, `estado`). Esta guía muestra ese comando y, cuando ayuda, su
equivalente con `docker`.

**Contenido**

1. [Requisitos](#1-requisitos) · [1.1 Memoria y swap](#11-memoria-y-swap)
2. [Configurar la cuenta de Google](#2-configurar-la-cuenta-de-google)
3. [Obtener el proyecto](#3-obtener-el-proyecto)
4. [Certificados TLS de Vault](#4-certificados-tls-de-vault)
5. [Levantar e inicializar Vault](#5-levantar-e-inicializar-vault)
6. [Guardar la contraseña de Google en Vault y crear el AppRole](#6-guardar-la-contraseña-de-google-en-vault-y-crear-el-approle) · [6.4 Credenciales perdidas o rechazadas](#64-si-no-tienes-role_id--secret_id-o-vault-los-rechaza)
7. [Configuración no sensible (`.env`)](#7-configuración-no-sensible-env)
8. [Arranque: probar y liberar](#8-arranque-probar-y-liberar)
9. [Operación diaria](#9-operación-diaria) · [9.12 Reportes PDF](#912-reportes-pdf-programados-del-dashboard)
10. [Solución de problemas](#10-solución-de-problemas)

---

## 1. Requisitos

| Requisito | Cómo verificarlo |
|-----------|------------------|
| Docker Engine y Docker Compose v2 | `docker compose version` |
| `mcp-server-wazuh` arriba en el puerto 8080 | `docker ps --filter name=mcp-server-wazuh` debe mostrar `0.0.0.0:8080->8080/tcp` |
| Para los PDFs: `mcp-server-wazuh` **0.5.0 o superior** con `WAZUH_DASHBOARD_URL` en su `.env` | `bash scripts/desplegar.sh pdf-dry-run` (9.12); actualización del MCP en [DESPLIEGUE.md, E](DESPLIEGUE.md#e-actualizar-el-mcp-mcp-server-wazuh) |
| Acceso a Docker Hardened Images | `docker login dhi.io` |
| Salida a Internet hacia `smtp.gmail.com:587` | `nc -vz smtp.gmail.com 587` |
| Memoria de Vault protegida contra swap | Ver 1.1. `bash scripts/desplegar.sh verificar` lo comprueba |
| `openssl` y `git` | `openssl version && git --version` |
| Una cuenta de Google para enviar (de preferencia dedicada, p. ej. `alertas@tu-dominio.com`) | — |

### 1.1 Memoria y swap

Vault suele usar `mlock` para que sus llaves y secretos en memoria nunca se escriban en disco. Muchos servidores
(por ejemplo, instancias EC2) no lo permiten y Vault no arranca ("Failed to lock memory"), por eso
`docker-compose.yml` lo ejecuta con `disable_mlock: true`. La protección equivalente es que **esa memoria no pueda ir
a la swap**, lo que se cumple de cualquiera de estas dos formas:

| Opción | Cómo | Cuándo |
|--------|------|--------|
| **Swap bloqueada por contenedor** (predeterminada) | `docker-compose.yml` fija `memswap_limit` igual a `mem_limit` para Vault (512 MB) y el reporteador (256 MB): esos contenedores no pueden usar swap. El resto del servidor (Wazuh, MCP) no cambia | El kernel permite limitar swap por contenedor: `docker info` **no** muestra `No swap limit support` |
| **Servidor sin swap** | `swapoff -a` y quitar la línea de swap de `/etc/fstab` | El kernel no permite limitar swap por contenedor. Antes, revisa con `free -h` que sobre RAM |

Comprobación: `bash scripts/desplegar.sh verificar`, sección **Memoria (swap)**.

Los límites se aplican al **crear** cada contenedor. Si ya existían antes de este cambio, recréalos:

```bash
docker compose up -d vault                  # recrea Vault: queda sellado, desbloquéalo (9.7)
bash scripts/desplegar.sh liberar           # recrea el reporteador (requiere VAULT_ROLE_ID / VAULT_SECRET_ID, 6.3)
```

Si un contenedor se reinicia y `docker inspect -f '{{.State.OOMKilled}}' <contenedor>` devuelve `true`, sube su
`mem_limit` y `memswap_limit` (ambos con el mismo valor) en `docker-compose.yml` y recréalo.

---

## 2. Configurar la cuenta de Google

El agente se autentica en `smtp.gmail.com:587` con **STARTTLS**, usando el correo de la cuenta y una
**contraseña de aplicación** de 16 caracteres. Google no acepta la contraseña normal de la cuenta para SMTP.

### 2.1 Activar la verificación en dos pasos

1. Entra con la cuenta que enviará los correos a <https://myaccount.google.com/security>.
2. En **Cómo inicias sesión en Google**, activa **Verificación en dos pasos**.

> **Google Workspace:** si la opción no aparece, un administrador debe permitirla en
> **Consola de administración → Seguridad → Autenticación → Verificación en dos pasos →
> "Permitir que los usuarios activen la verificación en dos pasos"**, para la unidad organizativa de la cuenta.

### 2.2 Crear la contraseña de aplicación

1. Abre <https://myaccount.google.com/apppasswords>.
2. Escribe un nombre que identifique el uso, p. ej. `wazuh-reporter`, y pulsa **Crear**.
3. Google muestra un código de 16 letras (`abcd efgh ijkl mnop`). **Cópialo sin espacios**; solo se muestra una vez.
4. No lo guardes en archivos ni en chats: en el paso 6 se guarda directamente en Vault.

> Si la cuenta tiene **Protección Avanzada** o el administrador deshabilitó las contraseñas de aplicación, no podrás
> crearla. Consulta la sección 2.4.

### 2.3 Remitente (`SMTP_FROM`)

- `SMTP_FROM` debe ser **la misma cuenta** que se autentica, o un alias configurado en Gmail en
  **Configuración → Cuentas → Enviar como**. Si no coincide, Gmail reescribe el remitente con la cuenta autenticada.
- Formato: `Wazuh Reporter <alertas@tu-dominio.com>`.
- Límites de envío: ~500 destinatarios/día en Gmail y ~2,000/día en Workspace. Un reporte diario queda muy por debajo.

> **Importante:** si cambias la contraseña normal de la cuenta, Google **revoca todas sus contraseñas de aplicación**.
> Habrá que crear una nueva y actualizar Vault (sección 9.5).

### 2.4 Si no se pueden crear contraseñas de aplicación

El agente **siempre** se autentica con usuario y contraseña (SMTP AUTH sobre STARTTLS). No es compatible con:

- el relay de Google Workspace configurado **solo por dirección IP**, sin autenticación;
- OAuth 2.0 (XOAUTH2).

Pide al administrador de Workspace que permita la verificación en dos pasos y las contraseñas de aplicación para la
unidad organizativa de la cuenta remitente, o usa una cuenta dedicada que sí las permita.

---

## 3. Obtener el proyecto

- **Despliegue manual con paquete** (recomendado para el servidor): [DESPLIEGUE.md](DESPLIEGUE.md), secciones A y B.1.
- **Con acceso a Git desde el servidor:** `git clone https://github.com/CTorresVX/Cron00.git`.

En ambos casos, inicia sesión en las imágenes endurecidas antes de compilar:

```bash
docker login dhi.io
```

---

## 4. Certificados TLS de Vault

Vault solo escucha por HTTPS. Se crea una **CA interna** y un certificado para Vault válido para los nombres
`vault` (cómo lo ve el reporteador) y `127.0.0.1` (cómo lo ve el CLI dentro del contenedor).

La forma simple es el script, que ejecuta los mismos comandos de abajo y no sobrescribe certificados existentes:

```bash
bash scripts/desplegar.sh certificados
```

Equivalente manual:

```bash
mkdir -p vault-certs && cd vault-certs

# CA interna (10 años)
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=wazuh-reporter-internal-ca"

# Certificado de Vault (2 años) firmado por la CA
openssl req -newkey rsa:2048 -nodes -keyout vault.key -out vault.csr -subj "/CN=vault"
printf "subjectAltName=DNS:vault,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > vault.ext
openssl x509 -req -in vault.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out vault.crt -days 730 -sha256 -extfile vault.ext

# Permisos: Vault corre como UID 100 / GID 1000; el reporteador (UID 65532) solo lee ca.crt
sudo chown 100:1000 vault.key vault.crt
chmod 600 vault.key
chmod 644 vault.crt ca.crt
rm -f vault.csr vault.ext ca.srl

# Mueve ca.key FUERA del servidor (p. ej. a tu gestor de secretos) y bórrala de aquí;
# solo se necesita para renovar el certificado (9.9). Si la pierdes, tendrás que crear una CA nueva.
cd ..
```

El reporteador confía en esta CA porque `docker-compose.yml` monta `vault-certs/ca.crt` y define `VAULT_CACERT`.
La carpeta `vault-certs/` está en `.gitignore`.

---

## 5. Levantar e inicializar Vault

```bash
docker compose up -d vault
docker exec -it wazuh-vault vault operator init
```

`operator init` muestra **5 llaves de desbloqueo (Unseal Keys)** y el **Initial Root Token**.
Guárdalos en un gestor de contraseñas o repártelos entre custodios. **No** los guardes en el servidor.

Desbloquea Vault con 3 de las 5 llaves (el comando pide la llave sin mostrarla):

```bash
docker exec -it wazuh-vault vault operator unseal   # llave 1
docker exec -it wazuh-vault vault operator unseal   # llave 2
docker exec -it wazuh-vault vault operator unseal   # llave 3
docker exec wazuh-vault vault status                # debe mostrar: Sealed  false
```

> Vault **vuelve a quedar sellado cada vez que se reinicia** el contenedor o el servidor. Mientras esté sellado, el
> reporte falla. Ver sección 9.7.

---

## 6. Guardar la contraseña de Google en Vault y crear el AppRole

Abre una sesión con el root token **sin dejarlo en el historial** y define un atajo para el CLI de Vault:

```bash
read -s -p 'Root token de Vault: ' VAULT_TOKEN; echo; export VAULT_TOKEN
vault() { docker exec -i -e VAULT_TOKEN wazuh-vault vault "$@"; }
```

### 6.1 Guardar las credenciales de Google

```bash
vault secrets enable -path=secret kv-v2

read -s -p 'Contraseña de aplicación de Google (16 letras, sin espacios): ' GPASS; echo
printf '%s' "$GPASS" | vault kv put secret/wazuh-reporter smtp_username="alertas@tu-dominio.com" smtp_password=-
unset GPASS

vault kv get -field=smtp_username secret/wazuh-reporter   # comprobación (no muestra la contraseña)
```

Cómo funciona:

- `read -s` pide la contraseña **sin mostrarla** y la guarda en la variable `GPASS`. Escríbela o pégala cuando
  aparezca el mensaje y pulsa Enter (no verás nada mientras escribes). No queda en el historial.
- `smtp_password=-` hace que Vault lea el valor de la **entrada estándar** (lo que envía `printf`): la contraseña
  nunca aparece como argumento de un proceso (visible con `ps`).
- `vault` es la función definida arriba: ejecuta el CLI dentro del contenedor `wazuh-vault` con tu `VAULT_TOKEN`.
- `kv put` **reemplaza** el secreto completo; para cambiar un solo campo usa `kv patch` (9.5).
- `unset GPASS` borra la contraseña de la sesión.

### 6.2 Política de solo lectura y AppRole

```bash
vault policy write wazuh-reporter - <<'EOF'
path "secret/data/wazuh-reporter" {
  capabilities = ["read"]
}
EOF

vault auth enable approle

# Token de 15 min por ciclo. secret_id sin caducidad: rótalo de forma programada (sección 9.6).
vault write auth/approle/role/wazuh-reporter \
  token_policies="wazuh-reporter" \
  token_ttl=15m token_max_ttl=30m \
  secret_id_ttl=0 secret_id_num_uses=0
```

### 6.3 Obtener role_id y secret_id y cerrar la sesión de administrador

**Qué son.** Son las credenciales con las que el reporteador inicia sesión en Vault (AppRole) para leer la
contraseña de Google:

| Variable | Qué es | Forma |
|----------|--------|-------|
| `VAULT_ROLE_ID` | Identifica el rol `wazuh-reporter`. No cambia | UUID, por ejemplo `a94bcde6-8572-…` |
| `VAULT_SECRET_ID` | La "contraseña" del rol. Cada vez que se genera uno es distinto; se puede revocar | UUID |

Juntos solo permiten **leer** `secret/wazuh-reporter` (política de 6.2). No van en `.env` ni en el repositorio.

```bash
export VAULT_ROLE_ID=$(vault read -field=role_id auth/approle/role/wazuh-reporter/role-id)
export VAULT_SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/wazuh-reporter/secret-id)

unset VAULT_TOKEN; unset -f vault
```

`VAULT_ROLE_ID` y `VAULT_SECRET_ID` quedan **solo en la sesión de la terminal**. Guárdalos en tu gestor de
contraseñas. Si los pierdes o Vault los rechaza, genera unos nuevos (6.4).

En sesiones posteriores, cárgalos desde tu gestor. Ejecuta cada línea **por separado** y pega el valor cuando lo
pida: si las pegas junto con otras líneas, `read` toma la línea siguiente como valor y Vault rechaza el login
(`HTTP 400`).

```bash
read -s -p 'VAULT_ROLE_ID: ' VAULT_ROLE_ID; echo; export VAULT_ROLE_ID
```

```bash
read -s -p 'VAULT_SECRET_ID: ' VAULT_SECRET_ID; echo; export VAULT_SECRET_ID
```

`verificar`, `liberar`, `test-email` y `run-once` prueban un login AppRole antes de continuar: si los valores no
sirven, lo dicen y no liberan nada.

Cuándo se necesitan:

| Situación | ¿Exportarlos en la sesión? |
|-----------|----------------------------|
| Liberar el servicio por primera vez o recrearlo (`liberar`: cambios de `.env`, actualizaciones) | Sí: Docker los copia al contenedor al crearlo |
| Operación diaria, reinicios del servidor, `docker compose restart/stop/start` | No: el contenedor los conserva |
| `test-email` o `run-once` **con el servicio ya liberado** | No: se ejecutan dentro del contenedor en marcha (9.2) |
| `test-email` o `run-once` **antes** de liberar (probar una imagen nueva) | Sí |

> **Excepción conocida a "cero secretos en disco":** al crear el contenedor, Docker guarda `VAULT_SECRET_ID` en su
> configuración, visible con `docker inspect` para `root` y el grupo `docker`. Ese acceso solo permite **leer** la
> contraseña de Google (la política es de solo lectura sobre una ruta). Mitigación: limita quién tiene acceso a
> `root`/`docker` y rota el `secret_id` cada 90 días (9.6).

### 6.4 Si no tienes role_id / secret_id o Vault los rechaza

Con el **root token** de Vault, un solo comando genera un `secret_id` nuevo, libera el servicio con él y, si lo
confirmas, revoca los anteriores:

```bash
bash scripts/desplegar.sh renovar-credenciales
```

1. Pide el root token sin mostrarlo (no lo pegues junto con otras líneas).
2. Lee el `role_id`, genera el `secret_id` y ejecuta `liberar`, que prueba el login antes de recrear el servicio.
   Si algo falla, no revoca nada.
3. Pregunta si revoca los `secret_id` anteriores. Responde `s` si los anteriores se perdieron o pudieron quedar
   expuestos; el que tengas guardado dejará de funcionar.
4. Pregunta si muestra `VAULT_ROLE_ID` y `VAULT_SECRET_ID`: responde `s`, guárdalos en tu gestor de contraseñas y
   limpia la pantalla con `clear`.

Si también perdiste el **root token**, genera uno nuevo con 3 de las llaves de unseal y revócalo al terminar:

```bash
docker exec -it wazuh-vault vault operator generate-root -init     # anota el OTP que muestra
docker exec -it wazuh-vault vault operator generate-root           # repite con 3 llaves distintas
# La última vez muestra "Encoded Token":
docker exec -it wazuh-vault vault operator generate-root -decode='<encoded-token>' -otp='<otp>'
```

El último comando muestra el root token nuevo. Úsalo con `renovar-credenciales` y después revócalo:

```bash
read -s -p 'Root token nuevo: ' VAULT_TOKEN; echo; export VAULT_TOKEN
docker exec -e VAULT_TOKEN wazuh-vault vault token revoke -self
unset VAULT_TOKEN
```

Para cancelar un `generate-root` a medias: `docker exec -it wazuh-vault vault operator generate-root -cancel`.

---

## 7. Configuración no sensible (`.env`)

```bash
cp .env.example .env
chmod 600 .env
nano .env
```

Valores a revisar:

| Variable | Valor para Google | Notas |
|----------|-------------------|-------|
| `SMTP_HOST` | `smtp.gmail.com` | |
| `SMTP_PORT` | `587` | STARTTLS. El agente no usa el puerto 465 |
| `SMTP_FROM` | `Wazuh Reporter <alertas@tu-dominio.com>` | La misma cuenta del paso 6.1 o un alias verificado |
| `SMTP_TO` | `soc@tu-dominio.com,infra@tu-dominio.com` | Destinatarios del reporte diario, separados por coma |
| `SMTP_TEST_TO` | `tu-correo@tu-dominio.com` | Solo para `--test-email`. Vacío = usa `SMTP_TO` |
| `CRON_SCHEDULE` | `0 0 8 * * *` | Formato `seg min hora día mes día_semana` |
| `CRON_TIMEZONE` | `America/Mexico_City` | También es la zona horaria de las fechas del correo y de la hora de los logs (por ejemplo `2026-12-01T08:00:00.000000-06:00`) |
| `DISCONNECTED_DAYS_THRESHOLD` | `5` | Días mínimos sin keepalive para reportar |
| `MCP_URL` | `http://host.docker.internal:8080/mcp` | El MCP que ya corre en el servidor. **No uses `127.0.0.1`**: dentro del contenedor es el propio contenedor |
| `RUN_ON_STARTUP` | `false` | Usa `--run-once` en lugar de esto para pruebas |
| `PDF_REPORTS_ENABLED` | `true` | `false` desactiva el envío de PDFs |
| `PDF_REPORTS_SCHEDULE` | `0 20 8 * * *` | Hora del envío de PDFs (zona `CRON_TIMEZONE`). Debe ser **después** de que el scheduler del Dashboard genere los reportes |
| `PDF_REPORTS_DASHBOARDS` | *(vacío)* | Vacío = todos los reportes programados (producción). Para filtrar: UUIDs de dashboard separados por comas (9.12) |
| `PDF_REPORTS_TIMEOUT_SECS` | `900` | Tiempo máximo para listar y generar todos los PDFs (cada dashboard tarda ~15 s en producción) |

Las variables booleanas (`*_VERIFY_TLS`, `RUN_ON_STARTUP`) solo aceptan `true` o `false`; cualquier otro valor detiene el arranque con un error.

El `.env` **no lleva contraseñas**: solo lo lee Docker Compose para armar la configuración del contenedor.

---

## 8. Arranque: probar y liberar

### 8.1 Verificar y compilar

```bash
bash scripts/desplegar.sh verificar      # debe terminar en "Todo listo."
bash scripts/desplegar.sh construir      # = docker compose build wazuh-reporter
```

### 8.2 Pruebas antes de liberar

Los cinco modos se ejecutan **una sola vez y terminan**, sin activar el cron:

| Paso | Comando | Qué valida | Envía correo | Usa Vault | Usa MCP |
|------|---------|------------|:---:|:---:|:---:|
| 1 | `--dry-run` | Conexión al MCP, formato de la respuesta, filtro de días | No | No | Sí |
| 2 | `--test-email` | Vault (AppRole), Google SMTP, formato del correo | Sí, `[PRUEBA]` a `SMTP_TEST_TO` | Sí | No (datos ficticios) |
| 3 | `--run-once` | Ciclo real completo | Sí, a `SMTP_TO` | Sí | Sí |
| 4 | `--pdf-dry-run` | MCP 0.5.0, sesión en el Dashboard, reportes de hoy y generación de PDFs | No | No | Sí |
| 5 | `--pdf-run-once` | Envío real de los PDFs de hoy | Sí, a `SMTP_TO` | Sí | Sí |

```bash
bash scripts/desplegar.sh dry-run        # 1) consulta real al MCP; imprime el reporte, no envía nada
bash scripts/desplegar.sh test-email     # 2) correo [PRUEBA] con datos ficticios
bash scripts/desplegar.sh run-once       # 3) opcional: reporte real a los destinatarios definitivos
bash scripts/desplegar.sh pdf-dry-run    # 4) busca y genera los PDFs de hoy; no envía nada
bash scripts/desplegar.sh pdf-run-once   # 5) opcional: envía los PDFs de hoy a los destinatarios definitivos
```

Antes de liberar, `test-email` y `run-once` usan un contenedor temporal
(`docker compose run --rm wazuh-reporter --test-email`) y necesitan `VAULT_ROLE_ID`/`VAULT_SECRET_ID` exportados (6.3).

Qué esperar:

- **`--dry-run`** registra `Evaluación de agentes completada agentes_recibidos=N total_match=M`, imprime la lista de
  equipos y termina con `Dry-run completado`.
  Compara `agentes_recibidos` con lo que muestra Wazuh para los agentes desconectados. **No liberes** si:
  - aparece `Bloque sin 'Agent ID' en la respuesta del MCP`: el formato de esta versión del MCP no es el esperado;
  - aparece `Formato de 'Last Keep Alive' no reconocido`: esos equipos quedarían fuera del reporte.
- **`--test-email`** termina con `Correo de prueba enviado`. En la bandeja de `SMTP_TEST_TO` llega un correo con
  `[PRUEBA]` en el asunto, un aviso amarillo y, con `DISCONNECTED_DAYS_THRESHOLD=5`, **4 equipos ficticios:
  901, 902, 907 y 903**, en ese orden. El 907
  debe mostrar `<b>PRUEBA</b>&"xss"` como texto, sin negritas.
- Revisa también la carpeta de **spam** la primera vez. Si cae ahí, márcalo como "No es spam".

### 8.3 Liberar el servicio

```bash
bash scripts/desplegar.sh liberar        # = docker compose up -d wazuh-reporter; requiere VAULT_* (6.3)
```

Debe mostrar `Servicio liberado` y, en el log, `Scheduler activo`. El primer reporte llega al siguiente horario de `CRON_SCHEDULE`
(por defecto, 8:00 AM hora de Ciudad de México).

---

## 9. Operación diaria

### 9.1 Ver estado y logs

```bash
bash scripts/desplegar.sh estado                      # contenedores, Vault y mensajes clave de 24 h
docker logs --since 24h wazuh-disconnected-reporter   # log completo
docker logs -f wazuh-disconnected-reporter            # en vivo
```

Mensajes clave en el log:

| Mensaje | Significado |
|---------|-------------|
| `Scheduler activo` | El servicio arrancó y espera el horario |
| `Evaluación de agentes completada agentes_recibidos=R total_match=N` | El MCP devolvió R agentes desconectados; N cumplen el umbral |
| `Reporte SMTP enviado correctamente` | El correo salió por Google |
| `Reportes programados del día encontrados=N` | El MCP encontró N reportes PDF de hoy para los dashboards configurados |
| `PDF generado reporte=… bytes=…` / `No se pudo generar el PDF reporte=…` | Resultado por cada PDF |
| `Reportes PDF enviados correctamente pdfs=N fallidos=M correos=K` | Salió el correo (o correos) de PDFs |
| `No se encontraron reportes PDF programados generados hoy` (advertencia) | Se envió el correo "no se generaron reportes hoy" (9.12) |
| `El MCP devolvió el máximo de agentes; el reporte puede estar incompleto` | Llegaron 500 agentes desconectados (el máximo). El correo lleva un aviso rojo |
| `Aviso de reporte fallido enviado` | Falló la consulta al MCP; se avisó por correo a `SMTP_TO` |
| `Error en el ciclo programado del reporte` | Falló el ciclo de ese día; el detalle viene en la misma línea. Ver sección 10 |
| `Señal de apagado recibida` / `Agente reporteador detenido` | `docker stop` o reinicio; esperó a que terminara el ciclo en curso |

Qué pasa cuando un ciclo falla (no hay reintento automático):

| Paso que falla | ¿Llega correo? | Cómo te enteras |
|----------------|----------------|-----------------|
| MCP / Wazuh (caído, sin respuesta, formato desconocido) | **Sí:** "Reporte diario (fecha): FALLÓ…" a `SMTP_TO`, con la causa | Correo y log |
| Vault (sellado, AppRole inválido) | No: sin Vault no hay credenciales de Google | Solo el log. **No llega ningún correo ese día** |
| Google SMTP (contraseña revocada, límite) | No | Solo el log. **No llega ningún correo ese día** |
| PDFs: MCP o Dashboard (caído, sesión rechazada, MCP sin las herramientas) | **Sí:** "Reportes PDF programados (fecha): FALLÓ…" con la causa | Correo y log |
| PDFs: uno o más PDFs no se pudieron generar | **Sí:** el correo de PDFs los lista en "No se pudieron generar" | Correo y log (el ciclo termina con error) |

Por eso, **si un día no llega ningún correo** (ni reporte ni aviso de fallo), revisa el log y el estado de Vault (9.7).
Corrige la causa y genera el reporte con `--run-once` (9.2).

### 9.2 Enviar el reporte ahora (fuera de horario)

Con el servicio ya liberado **no hace falta exportar nada**: se ejecuta dentro del contenedor en marcha, que ya
tiene sus credenciales de Vault.

```bash
bash scripts/desplegar.sh run-once       # reporte REAL a SMTP_TO
bash scripts/desplegar.sh test-email     # correo [PRUEBA] con datos ficticios a SMTP_TEST_TO
bash scripts/desplegar.sh pdf-run-once   # PDFs programados de hoy a SMTP_TO
```

Equivale a `docker exec wazuh-disconnected-reporter wazuh-disconnected-reporter --run-once`. Prueba la versión que
está corriendo. Para probar una imagen recién construida **antes** de liberarla, exporta `VAULT_ROLE_ID` y
`VAULT_SECRET_ID`: el script usa entonces un contenedor temporal con la imagen nueva.

### 9.3 Cambiar horario, umbral o destinatarios

1. Edita `.env` (`CRON_SCHEDULE`, `DISCONNECTED_DAYS_THRESHOLD`, `SMTP_TO`, etc.).
2. Exporta `VAULT_ROLE_ID` y `VAULT_SECRET_ID` (los tienes en tu gestor de contraseñas).
3. Recrea el contenedor:

```bash
bash scripts/desplegar.sh liberar
```

### 9.4 Detener y reanudar

```bash
docker compose stop wazuh-reporter      # pausa los reportes
docker compose start wazuh-reporter     # reanuda (conserva la configuración y las variables de Vault)
```

`docker compose stop` espera a que termine el ciclo en curso (hasta 16 minutos, `stop_grace_period`) antes de
detenerlo, así que no corta un correo a medio enviar.

### 9.5 Rotar la contraseña de aplicación de Google

No requiere reiniciar: el agente lee Vault en cada ciclo.

1. Crea una nueva contraseña de aplicación (sección 2.2).
2. Actualízala en Vault:

   ```bash
   read -s -p 'Root token de Vault: ' VAULT_TOKEN; echo; export VAULT_TOKEN
   read -s -p 'Nueva contraseña de aplicación: ' GPASS; echo
   printf '%s' "$GPASS" | docker exec -i -e VAULT_TOKEN wazuh-vault vault kv patch secret/wazuh-reporter smtp_password=-
   unset GPASS VAULT_TOKEN
   ```

3. Verifica con `bash scripts/desplegar.sh test-email` (con el servicio liberado no requiere `VAULT_*`).
4. Revoca la contraseña anterior en <https://myaccount.google.com/apppasswords>.

Para cambiar la **cuenta** de envío, usa el mismo `kv patch` con `smtp_username` y `smtp_password`, y ajusta
`SMTP_FROM` en `.env` (9.3).

### 9.6 Rotar el secret_id de Vault (recomendado cada 90 días)

```bash
bash scripts/desplegar.sh renovar-credenciales
```

Genera un `secret_id` nuevo, libera el servicio con él y, al confirmar con `s`, revoca los anteriores. Guarda los
valores nuevos en tu gestor de contraseñas (el comando los muestra solo si se lo pides). Detalle en 6.4.

### 9.7 Después de reiniciar el servidor o Vault

Vault arranca **sellado**. El reporteador se reinicia solo, pero fallará hasta que desbloquees Vault:

```bash
docker exec wazuh-vault vault status                # Sealed: true
docker exec -it wazuh-vault vault operator unseal   # repetir con 3 llaves
bash scripts/desplegar.sh estado                    # Sealed: false y servicio arriba
```

Si el reinicio fue antes de las 8:00 y desbloqueas a tiempo, no se pierde el reporte. Si fue después, envíalo con
`bash scripts/desplegar.sh run-once` (no requiere `VAULT_*`). Si se perdió el envío de PDFs, envíalo el mismo día
con `bash scripts/desplegar.sh pdf-run-once` (solo envía los reportes de hoy).

### 9.8 Actualizar a una nueva versión

Sigue [DESPLIEGUE.md, sección C](DESPLIEGUE.md#c-actualizar-a-una-versión-nueva): copiar el paquete nuevo,
`verificar`, `construir`, `dry-run`, `test-email` y `liberar` (este último requiere `VAULT_*`).

**Actualizar Vault.** La imagen está fijada (`hashicorp/vault:2.2.2` en `docker-compose.yml`) para que no cambie de
versión sin aviso. Para actualizarla:

1. Lee las notas de la versión nueva en <https://developer.hashicorp.com/vault/docs/updates/release-notes>.
2. Haz un respaldo (9.10).
3. Cambia la etiqueta en `docker-compose.yml` y ejecuta `docker compose up -d vault`.
4. Desbloquea Vault (9.7) y comprueba con `bash scripts/desplegar.sh test-email`.

### 9.9 Renovar el certificado de Vault (cada 2 años)

1. Copia de vuelta `ca.key` (la guardaste fuera del servidor en el paso 4) a `vault-certs/`.
2. Repite el paso 4 desde `# Certificado de Vault` hasta los permisos, sin regenerar la CA.
3. Elimina de nuevo `ca.key` del servidor.
4. Ejecuta `docker compose restart vault` y desbloquea Vault (9.7).

Si generas una CA nueva, recrea también el reporteador (`docker compose up -d --force-recreate wazuh-reporter`,
con `VAULT_ROLE_ID`/`VAULT_SECRET_ID` exportados).

### 9.10 Respaldar y restaurar Vault

El volumen de Vault guarda la contraseña de Google y la configuración del AppRole. Sus datos están **cifrados**: un
respaldo solo sirve junto con las llaves de desbloqueo. Guarda respaldos y llaves **en lugares distintos**.

Respaldo (Vault queda detenido unos segundos; hazlo fuera del horario del reporte):

```bash
VOL=$(docker volume ls -q --filter name=vault_data)
mkdir -p backups
docker compose stop vault
docker run --rm -v "$VOL":/data:ro -v "$PWD/backups":/backup --entrypoint tar   hashicorp/vault:2.2.2 czf /backup/vault-data-$(date +%F).tar.gz -C /data .
docker compose start vault
docker exec -it wazuh-vault vault operator unseal   # repetir con 3 llaves (9.7)
```

Copia el archivo de `backups/` fuera del servidor. La carpeta `backups/` no se sube a Git (`.gitignore`).

Restauración (reemplaza todos los datos actuales de Vault):

```bash
VOL=$(docker volume ls -q --filter name=vault_data)
docker compose stop wazuh-reporter vault
docker run --rm -v "$VOL":/data -v "$PWD/backups":/backup --entrypoint sh hashicorp/vault:2.2.2   -c 'rm -rf /data/* && tar xzf /backup/vault-data-AAAA-MM-DD.tar.gz -C /data'
docker compose start vault
docker exec -it wazuh-vault vault operator unseal   # con las llaves de ESE respaldo
docker compose start wazuh-reporter
```

Si no tienes respaldo, puedes rehacer los pasos 5 y 6: solo contiene la contraseña de Google y el AppRole.

### 9.11 Desinstalar

```bash
docker compose down            # detiene y elimina contenedores (conserva los datos de Vault)
docker compose down -v         # además BORRA los datos de Vault (irreversible)
```

Revoca también la contraseña de aplicación en Google.


### 9.12 Reportes PDF programados del Dashboard

Todos los días a `PDF_REPORTS_SCHEDULE` (08:20 por defecto) el reporteador pide al MCP:

1. `get_wazuh_scheduled_reports`: las instancias del plugin **Reporting** creadas **hoy** (zona `CRON_TIMEZONE`) por
   definiciones **programadas** (`Schedule`) en formato **PDF**, de los dashboards de `PDF_REPORTS_DASHBOARDS`. Si una
   definición generó varias instancias hoy, se toma la más reciente. Las ejecuciones bajo demanda no se incluyen.
2. `get_wazuh_report_pdf` por cada una. El Dashboard **no guarda** los PDF de dashboards (los dibuja el navegador al
   pulsar "Download"), así que el MCP los genera: abre el dashboard con el rango de tiempo de la instancia en
   Chromium sin pantalla, con la sesión del Dashboard, espera a que se dibujen todos los paneles y lo imprime a PDF
   (una página, con el nombre del reporte y el rango en el encabezado). Tarda ~15 s por reporte en producción. El reporteador
   valida el resultado (`%PDF`).

Luego envía **un correo** a `SMTP_TO` con todos los PDFs adjuntos y una tabla (reporte, dashboard, hora, archivo,
tamaño, SHA-256). Si los adjuntos superan ~17 MB, se reparten en varios correos ("parte 1 de N"), porque Gmail
limita cada mensaje a 25 MB.

Comprobar sin enviar (no requiere `VAULT_*`):

```bash
bash scripts/desplegar.sh pdf-dry-run
```

Muestra `Reportes programados del día encontrados=N`, una línea por PDF (archivo, tamaño, SHA-256) y los que fallaron.

Antes de la hora del scheduler del Dashboard todavía no hay reportes de hoy (`encontrados=0` es normal). Para probar
con los de otro día, pasa la fecha:

```bash
docker compose run --rm wazuh-reporter --pdf-dry-run 2026-11-29
# o bien: bash scripts/desplegar.sh pdf-dry-run 2026-11-29
```

Para probar todos los reportes sin importar `PDF_REPORTS_DASHBOARDS`, agrega `-e PDF_REPORTS_DASHBOARDS=` después de
`run --rm`.

Ajustes:

- **Cambiar los dashboards o la hora:** edita `PDF_REPORTS_DASHBOARDS` o `PDF_REPORTS_SCHEDULE` en `.env` y aplica
  con `bash scripts/desplegar.sh liberar` (9.3). El ID de un dashboard es la parte de su URL después de `/view/`
  (normalmente un UUID, por ejemplo `80d759ef-7ca7-5fef-89cc-610612929b41`). Para ver el de cada definición: Reporting
  → Report definitions → la definición → "Report source".
- **La hora debe ser posterior** a la del scheduler de las definiciones en el Dashboard (Reporting → Report
  definitions). Si un reporte se genera a las 08:15, el envío de las 08:20 lo incluye; si se genera después, no.
  Una definición nueva solo cuenta desde su primera ejecución programada. En producción (2026-11-30) las definiciones
  "Vexi TMV1 diario" corren a las 08:00 y las "Daily…" a las 08:30, por eso el envío está a las 08:40
  (`PDF_REPORTS_SCHEDULE=0 40 8 * * *`) con `PDF_REPORTS_DASHBOARDS` vacío.
- **Desactivar:** `PDF_REPORTS_ENABLED=false` y `liberar`.

Por qué funciona así: [ADR-001](decisions/ADR-001-acceso-a-wazuh-solo-via-mcp.md) (Wazuh solo vía MCP) y
[ADR-002](decisions/ADR-002-envio-diario-de-pdfs-programados.md) (qué PDFs se envían y cuándo).

Si llega "no se generaron reportes hoy": revisa en Wazuh Dashboard → Reporting que las definiciones programadas estén
activas y que hoy aparezcan sus reportes, y que sus dashboards de origen estén en `PDF_REPORTS_DASHBOARDS`. Después
envía con `bash scripts/desplegar.sh pdf-run-once`.

---

## 10. Solución de problemas

| Síntoma en el log | Causa probable | Solución |
|-------------------|----------------|----------|
| `535-5.7.8 Username and Password not accepted` | Contraseña de aplicación incorrecta o revocada (p. ej., tras cambiar la contraseña de la cuenta) | Crea una nueva (2.2) y actualiza Vault (9.5) |
| `534-5.7.9 Application-specific password required` | Se guardó la contraseña normal de la cuenta | Guarda en Vault una contraseña de aplicación (2.2, 9.5) |
| `Tampoco se pudo enviar el aviso de reporte fallido` | Falló el MCP **y** el envío por Google | Revisa ambas causas en el log; empieza por la de SMTP |
| `550-5.4.5 Daily user sending limit exceeded` | Límite diario de Google alcanzado | Espera 24 h o usa una cuenta dedicada |
| `Error al enviar el correo vía SMTP` con timeout o conexión rechazada | Firewall bloquea la salida al puerto 587 | Permite la salida TCP 587 hacia `smtp.gmail.com` (ver requisitos, sección 1) |
| El correo llega con otro remitente | `SMTP_FROM` no es la cuenta autenticada ni un alias verificado | Ajusta `SMTP_FROM` (2.3, 9.3) |
| `Falló autenticación AppRole en Vault (HTTP 503)` | Vault sellado | Desbloquéalo (9.7) |
| El contenedor `wazuh-vault` se reinicia en bucle y `docker logs wazuh-vault` dice `Failed to lock memory` | Configuración de Vault con `disable_mlock:false` en un host sin mlock (versiones anteriores de `docker-compose.yml`) | Usa el `docker-compose.yml` actual (`disable_mlock:true`) y revisa la protección de swap (1.1) |
| `verificar`: `hay swap y el kernel no permite bloquearla por contenedor` | El kernel no admite limitar swap por contenedor (`docker info` muestra `No swap limit support`) | Desactiva la swap del servidor (1.1) |
| `verificar`: `<contenedor> se creó sin bloqueo de swap` | El contenedor se creó antes de agregar `memswap_limit` | Recréalo (1.1) |
| Un contenedor se reinicia y `docker inspect -f '{{.State.OOMKilled}}'` da `true` | Se quedó sin memoria con el límite de `docker-compose.yml` | Sube `mem_limit` y `memswap_limit` con el mismo valor y recréalo (1.1) |
| `Falló autenticación AppRole en Vault (HTTP 400)` | `role_id`/`secret_id` mal capturados (por ejemplo, `read` pegado junto con otras líneas), revocados o faltantes | Vuelve a exportarlos **una línea a la vez** (6.3) y ejecuta `liberar`. Si no los tienes o Vault los sigue rechazando: `renovar-credenciales` (6.4) |
| `Vault respondió con error HTTP 403` | La política no permite leer la ruta | Revisa la política `wazuh-reporter` (6.2) y `VAULT_SECRET_PATH` |
| `Configura VAULT_ROLE_ID + VAULT_SECRET_ID ...` | Se ejecutó `docker compose run`/`up` sin exportar las variables | Expórtalas (6.3) y repite. Con el servicio liberado usa `bash scripts/desplegar.sh test-email`/`run-once`, que no las necesita |
| `No se pudo leer VAULT_CACERT` | Falta `vault-certs/ca.crt` o no es legible | Revisa el paso 4 (permisos `644`) |
| `Error en autenticación AppRole contra Vault` con error de certificado | El certificado no incluye `DNS:vault` o no lo firmó `ca.crt` | Regenera el certificado (paso 4) |
| `Falló el handshake MCP` / `Connection refused` hacia `127.0.0.1:8080` | `MCP_URL` apunta al propio contenedor | `MCP_URL=http://host.docker.internal:8080/mcp` en `.env` (sección 7) |
| `Falló el handshake MCP` / `Connection refused` hacia `host.docker.internal:8080` | El MCP está caído o no publica el 8080 | `docker ps --filter name=mcp-server-wazuh` y revisa sus logs |
| `Bloque sin 'Agent ID' en la respuesta del MCP` o `La respuesta JSON del servidor MCP ...` | El MCP responde en un formato distinto del esperado (otra versión) | Revisa la versión del MCP; reporta el caso con la salida de `--dry-run` |
| `El servidor MCP reportó un error al ejecutar get_wazuh_agents: Error retrieving agents ...` | El MCP no pudo consultar Wazuh (credenciales o conexión en su `.env`) | Revisa los logs y el `.env` del contenedor del MCP |
| `Formato de 'Last Keep Alive' no reconocido; se omite del reporte` (advertencia) | La fecha llega en un formato que el agente no interpreta | Reporta el caso con el `valor` que muestra el log; ese equipo no aparece en el correo |
| `MCP_VERIFY_TLS debe ser 'true' o 'false'` (o `VAULT_VERIFY_TLS`, `RUN_ON_STARTUP`) | Valor no válido en `.env` (p. ej. `1` o `yes`) | Usa exactamente `true` o `false` |
| `Tiempo de espera agotado (60s)` | El MCP o Wazuh tardan demasiado | Sube `MCP_TIMEOUT_SECS` en `.env` (9.3) |
| `El servidor MCP no expone la herramienta get_wazuh_scheduled_reports` | El MCP es anterior a 0.5.0 | Actualiza el MCP ([DESPLIEGUE.md, E](DESPLIEGUE.md#e-actualizar-el-mcp-mcp-server-wazuh)) |
| `... Wazuh Dashboard is not configured: set WAZUH_DASHBOARD_URL ...` | Falta `WAZUH_DASHBOARD_URL` en el `.env` del MCP | Agrégala y reinicia el MCP (DESPLIEGUE.md, E) |
| `Error logging in from Wazuh Dashboard: login failed (HTTP 401)` | Usuario o contraseña del Dashboard incorrectos en el `.env` del MCP | Corrige `WAZUH_DASHBOARD_USERNAME`/`WAZUH_DASHBOARD_PASSWORD` y reinicia el MCP |
| `Chromium did not produce a PDF`, `PDF too large` o `rendering took longer than …` | Chromium no pudo imprimir ese dashboard (demasiado grande o lento) | Ábrelo en el Dashboard con el rango del reporte; reduce paneles o el rango de la definición |
| `cannot start Chromium` | Imagen del MCP incompleta | Vuelve a cargar la imagen 0.5.0 del MCP (DESPLIEGUE.md, E) |
| Llega "no se generaron reportes hoy" | El scheduler del Dashboard no generó reportes antes de `PDF_REPORTS_SCHEDULE`, o los IDs de `PDF_REPORTS_DASHBOARDS` no coinciden | 9.12 |
| `Tiempo de espera agotado (900s)` en PDFs | Muchos PDFs o Dashboard lento | Sube `PDF_REPORTS_TIMEOUT_SECS` (y, si pasa de 900, `stop_grace_period` en `docker-compose.yml`) |
| `the Dashboard showed its login page` | El Dashboard no aceptó la sesión del MCP en el navegador | Revisa `WAZUH_DASHBOARD_URL` (la misma dirección para login y dashboards) y el usuario del MCP |
| `no dashboard panels appeared` | El dashboard no existe, está en otro tenant o el usuario no puede verlo | Abre la URL del reporte con ese usuario en el Dashboard |
| No llega el correo, pero el log dice `enviado correctamente` | Filtro de spam | Revisa spam y agrega el remitente a contactos o a una regla de "nunca enviar a spam" |
