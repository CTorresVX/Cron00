#!/usr/bin/env bash
# Despliegue manual del reporteador en el servidor (Debian + Docker).
# Uso: bash scripts/desplegar.sh <comando>     (ver "ayuda" al final o docs/DESPLIEGUE.md)
#
# No muestra ni guarda secretos. Los comandos que usan Vault comprueban que VAULT_ROLE_ID y VAULT_SECRET_ID
# estén exportados y que Vault los acepte (login AppRole de prueba; el secret_id va por stdin).

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly SERVICIO="wazuh-reporter"
readonly CONTENEDOR="wazuh-disconnected-reporter"
readonly VAULT="wazuh-vault"
readonly ROL_APPROLE="wazuh-reporter"

if [[ -t 1 ]]; then
  VERDE=$'\e[32m'; ROJO=$'\e[31m'; AMARILLO=$'\e[33m'; NEGRITA=$'\e[1m'; NORMAL=$'\e[0m'
else
  VERDE=""; ROJO=""; AMARILLO=""; NEGRITA=""; NORMAL=""
fi

errores=0
ok()      { echo "  ${VERDE}✔${NORMAL} $*"; }
falla()   { echo "  ${ROJO}✖${NORMAL} $*"; errores=$((errores + 1)); }
aviso()   { echo "  ${AMARILLO}!${NORMAL} $*"; }
titulo()  { echo; echo "${NEGRITA}$*${NORMAL}"; }
detener() { echo "${ROJO}Error:${NORMAL} $*" >&2; exit 1; }

# Valor de una variable en .env (sin evaluar el archivo como shell)
valor_env() {
  { grep -E "^[[:space:]]*$1=" .env 2>/dev/null || true; } | tail -n1 | cut -d= -f2- | sed -e 's/^["'\'']//' -e 's/["'\'']$//'
}

puerto_abierto() { timeout 5 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }

readonly UUID_RE='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

# Comprueba VAULT_ROLE_ID / VAULT_SECRET_ID con un login AppRole real (dentro del contenedor de Vault).
# El secret_id viaja por stdin, nunca como argumento; el token obtenido no se muestra y caduca solo (token_ttl).
# Devuelve 0 si Vault los acepta; si no, deja el motivo en $motivo_approle.
motivo_approle=""
approle_valido() {
  motivo_approle=""
  if [[ ! "$VAULT_ROLE_ID" =~ $UUID_RE || ! "$VAULT_SECRET_ID" =~ $UUID_RE ]]; then
    motivo_approle="VAULT_ROLE_ID o VAULT_SECRET_ID no tiene forma de UUID (¿se pegaron varias líneas a la vez en read?)"
    return 1
  fi
  if [[ -z "$(docker ps --quiet --filter "name=^${VAULT}$" 2>/dev/null)" ]]; then
    motivo_approle="Vault no está corriendo"
    return 1
  fi
  if ! printf '%s' "$VAULT_SECRET_ID" |
    docker exec -i "$VAULT" vault write -field=token_accessor auth/approle/login \
      role_id="$VAULT_ROLE_ID" secret_id=- >/dev/null 2>&1; then
    motivo_approle="Vault rechazó el login AppRole: role_id o secret_id incorrectos, o Vault sellado (docs/OPERACION.md, 6.3)"
    return 1
  fi
}

requiere_vault_vars() {
  [[ -n "${VAULT_ROLE_ID:-}" && -n "${VAULT_SECRET_ID:-}" ]] ||
    detener "exporta VAULT_ROLE_ID y VAULT_SECRET_ID en esta sesión (docs/OPERACION.md, 6.3)."
  approle_valido || detener "$motivo_approle. No se libera: el servicio fallaría en cada ciclo."
  ok "Vault acepta VAULT_ROLE_ID y VAULT_SECRET_ID"
}

# Vault corre con disable_mlock=true: sus llaves y secretos en memoria no deben llegar a la swap.
# Basta con una de dos: el servidor no tiene swap, o el contenedor no puede usarla
# (memswap_limit = mem_limit en docker-compose.yml, requiere soporte del kernel). docs/OPERACION.md, 1.1.
verificar_swap() {
  titulo "Memoria (swap)"
  if [[ -z "$(swapon --noheadings 2>/dev/null || true)" ]]; then
    ok "el servidor no tiene swap activa"
    return 0
  fi

  local info
  info="$(docker info 2>&1 || true)"
  if grep -qi "no swap limit support" <<<"$info"; then
    falla "hay swap y el kernel no permite bloquearla por contenedor: desactívala (swapoff -a y quítala de /etc/fstab)"
    return 0
  fi
  ok "hay swap en el servidor; el kernel permite bloquearla por contenedor"

  local c limites mem swap
  for c in "$VAULT" "$CONTENEDOR"; do
    limites="$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' "$c" 2>/dev/null || true)"
    if [[ -z "$limites" ]]; then
      aviso "$c aún no existe: el bloqueo de swap se aplicará al crearlo"
      continue
    fi
    read -r mem swap <<<"$limites"
    if (( mem > 0 && mem == swap )); then
      ok "$c no puede usar swap"
    else
      falla "$c se creó sin bloqueo de swap: recréalo (docs/OPERACION.md, 1.1)"
    fi
  done
}

cmd_verificar() {
  titulo "Docker"
  if ! command -v docker >/dev/null; then
    falla "docker no está instalado"; echo; return 1
  elif ! docker info >/dev/null 2>&1; then
    falla "el daemon de Docker no responde (sudo systemctl start docker, o agrega tu usuario al grupo docker)"; echo; return 1
  fi
  ok "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  if docker compose version >/dev/null 2>&1; then ok "docker compose v2"
  else falla "falta docker compose v2"; fi
  if grep -q 'dhi.io' "${HOME}/.docker/config.json" 2>/dev/null; then ok "sesión iniciada en dhi.io"
  else aviso "no veo sesión en dhi.io: ejecuta 'docker login dhi.io' antes de construir"; fi

  verificar_swap

  titulo "Configuración (.env)"
  if [[ -f .env ]]; then
    ok ".env existe"
    [[ "$(stat -c %a .env)" == "600" ]] || aviso ".env debería tener permisos 600 (chmod 600 .env)"
    for var in SMTP_FROM SMTP_TO; do
      v="$(valor_env "$var")"
      if [[ -z "$v" ]]; then falla "$var está vacío"
      elif [[ "$v" == *ejemplo.com* || "$v" == *tu-dominio.com* ]]; then falla "$var conserva el valor de ejemplo ($v)"
      else ok "$var = $v"; fi
    done
    mcp_url="$(valor_env MCP_URL)"
    if [[ "$mcp_url" =~ ://(127\.0\.0\.1|localhost|\[::1\])[:/] ]]; then
      falla "MCP_URL=$mcp_url apunta al propio contenedor; usa http://host.docker.internal:8080/mcp"
    else
      ok "MCP_URL = ${mcp_url:-http://host.docker.internal:8080/mcp (valor por defecto)}"
    fi
    if [[ "$(valor_env PDF_REPORTS_ENABLED)" != "false" ]]; then
      dashboards="$(valor_env PDF_REPORTS_DASHBOARDS)"
      if [[ -z "$dashboards" ]]; then
        aviso "PDF_REPORTS_DASHBOARDS vacío: se enviarán TODOS los reportes programados del Dashboard"
      elif [[ "$dashboards" == *id-dashboard-* ]]; then
        falla "PDF_REPORTS_DASHBOARDS conserva el valor de ejemplo ($dashboards)"
      else
        ok "PDF_REPORTS_DASHBOARDS = $dashboards"
        local id
        for id in ${dashboards//,/ }; do
          [[ "$id" =~ $UUID_RE ]] ||
            aviso "$id no parece un ID de dashboard (UUID tras /view/ en su URL): revísalo con pdf-dry-run"
        done
      fi
    fi
    host="$(valor_env SMTP_HOST)"; host="${host:-smtp.gmail.com}"
    port="$(valor_env SMTP_PORT)"; port="${port:-587}"
  else
    falla ".env no existe (cp .env.example .env && chmod 600 .env)"
    host="smtp.gmail.com"; port="587"
  fi

  titulo "Certificados de Vault (vault-certs/)"
  for f in ca.crt vault.crt vault.key; do
    if [[ -f "vault-certs/$f" ]]; then ok "$f"; else falla "falta vault-certs/$f (bash scripts/desplegar.sh certificados)"; fi
  done
  if [[ -f vault-certs/vault.key ]]; then
    [[ "$(stat -c %u vault-certs/vault.key)" == "100" ]] || falla "vault.key debe pertenecer al UID 100 (sudo chown 100:1000 vault-certs/vault.key vault-certs/vault.crt)"
  fi
  if [[ -f vault-certs/ca.crt && "$(stat -c %a vault-certs/ca.crt)" != "644" ]]; then
    falla "ca.crt debe tener permisos 644 (el reporteador lo lee como UID 65532)"
  fi
  [[ ! -f vault-certs/ca.key ]] || aviso "ca.key sigue en el servidor: muévela a un lugar seguro (docs/OPERACION.md, paso 4)"

  titulo "Servicios"
  mcp="$(docker ps --filter publish=8080 --format '{{.Names}} ({{.Image}})' 2>/dev/null || true)"
  mcp="${mcp%%$'\n'*}"
  if [[ -n "$mcp" ]]; then ok "MCP en el puerto 8080: $mcp"; else falla "ningún contenedor publica el puerto 8080 (¿mcp-server-wazuh está arriba?)"; fi
  if puerto_abierto 127.0.0.1 8080; then ok "puerto 8080 responde en el host"; else falla "el puerto 8080 no responde en 127.0.0.1"; fi
  if puerto_abierto "$host" "$port"; then ok "salida a $host:$port"; else falla "sin salida a $host:$port (firewall)"; fi

  if [[ -n "$(docker ps --quiet --filter "name=^${VAULT}$" 2>/dev/null)" ]]; then
    if docker exec "$VAULT" vault status >/dev/null 2>&1; then ok "Vault arriba y desbloqueado"
    else falla "Vault está sellado o sin inicializar (docker exec -it $VAULT vault operator unseal)"; fi
  else
    aviso "Vault no está corriendo (primera vez: docker compose up -d vault y docs/OPERACION.md, pasos 5 y 6)"
  fi

  titulo "Sesión"
  if [[ -n "${VAULT_ROLE_ID:-}" && -n "${VAULT_SECRET_ID:-}" ]]; then
    if approle_valido; then ok "VAULT_ROLE_ID y VAULT_SECRET_ID exportados y aceptados por Vault"
    else falla "$motivo_approle"; fi
  else aviso "VAULT_ROLE_ID / VAULT_SECRET_ID no exportados: necesarios para liberar (y para test-email/run-once/pdf-run-once antes de liberar)"; fi

  echo
  if (( errores > 0 )); then
    echo "${ROJO}${errores} problema(s) por resolver.${NORMAL}"
    return 1
  fi
  echo "${VERDE}Todo listo.${NORMAL}"
}

cmd_certificados() {
  [[ ! -e vault-certs/vault.crt ]] || detener "vault-certs/vault.crt ya existe; no lo sobrescribo. Para renovar, ver docs/OPERACION.md, 9.9."
  command -v openssl >/dev/null || detener "falta openssl"
  mkdir -p vault-certs
  (
    cd vault-certs
    openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
      -keyout ca.key -out ca.crt -subj "/CN=wazuh-reporter-internal-ca"
    openssl req -newkey rsa:2048 -nodes -keyout vault.key -out vault.csr -subj "/CN=vault"
    printf "subjectAltName=DNS:vault,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > vault.ext
    openssl x509 -req -in vault.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out vault.crt -days 730 -sha256 -extfile vault.ext
    rm -f vault.csr vault.ext ca.srl
    chmod 600 vault.key ca.key
    chmod 644 vault.crt ca.crt
    sudo chown 100:1000 vault.key vault.crt
  )
  ok "Certificados creados en vault-certs/"
  aviso "Mueve vault-certs/ca.key FUERA del servidor (la necesitarás para renovar en 2 años) y bórrala de aquí."
}

cmd_construir()  { docker compose build "$SERVICIO"; }
cmd_dry_run()    { docker compose run --rm "$SERVICIO" --dry-run; }
# Ejecución única (--test-email / --run-once). Con VAULT_* en la sesión usa un contenedor temporal
# con la imagen recién construida. Sin ellas, se ejecuta dentro del servicio en marcha, que ya tiene
# sus credenciales de Vault (prueba la versión que está corriendo, no la recién construida).
ejecucion_unica() {
  if [[ -n "${VAULT_ROLE_ID:-}" && -n "${VAULT_SECRET_ID:-}" ]]; then
    requiere_vault_vars
    docker compose run --rm "$SERVICIO" "$1"
  elif [[ -n "$(docker ps --quiet --filter "name=^${CONTENEDOR}$" 2>/dev/null)" ]]; then
    aviso "Sin VAULT_ROLE_ID/VAULT_SECRET_ID en la sesión: se ejecuta dentro del servicio en marcha ($CONTENEDOR)."
    docker exec "$CONTENEDOR" /usr/local/bin/wazuh-disconnected-reporter "$1"
  else
    detener "exporta VAULT_ROLE_ID y VAULT_SECRET_ID (docs/OPERACION.md, 6.3) o libera primero el servicio."
  fi
}

cmd_test_email()   { ejecucion_unica --test-email; }
cmd_run_once()     { ejecucion_unica --run-once; }
cmd_pdf_run_once() { ejecucion_unica --pdf-run-once; }
cmd_pdf_dry_run()  { docker compose run --rm "$SERVICIO" --pdf-dry-run ${1:+"$1"}; }

cmd_liberar() {
  requiere_vault_vars
  docker compose up -d "$SERVICIO"
  sleep 3
  docker compose ps
  echo
  docker logs --tail 20 "$CONTENEDOR"
  local logs
  logs="$(docker logs "$CONTENEDOR" 2>&1)"
  if grep -q "Scheduler activo" <<<"$logs"; then
    echo; echo "${VERDE}Servicio liberado: equipos desconectados en CRON_SCHEDULE y PDFs en PDF_REPORTS_SCHEDULE.${NORMAL}"
  else
    echo; echo "${ROJO}No aparece 'Scheduler activo' en el log; revisa los mensajes anteriores.${NORMAL}"
    return 1
  fi
}

# Genera un secret_id nuevo del AppRole con el root token de Vault, libera el servicio con él y, si
# lo confirmas, revoca los anteriores. Sirve cuando no tienes VAULT_ROLE_ID / VAULT_SECRET_ID o
# Vault los rechaza (HTTP 400). El root token se pide sin eco y viaja por el entorno de docker exec,
# nunca como argumento; los valores nuevos solo se muestran si lo pides, para guardarlos en tu gestor.
cmd_renovar_credenciales() {
  [[ -n "$(docker ps --quiet --filter "name=^${VAULT}$" 2>/dev/null)" ]] ||
    detener "Vault no está corriendo (docker compose up -d vault)."
  docker exec "$VAULT" vault status >/dev/null 2>&1 ||
    detener "Vault está sellado: desbloquéalo primero (docs/OPERACION.md, 9.7)."

  # Descarta lo que se haya pegado de más en la terminal: si no, read tomaría esa línea como token.
  while read -r -t 0 </dev/tty 2>/dev/null; do read -r _ </dev/tty || break; done

  local token=""
  read -r -s -p 'Root token de Vault (no se muestra): ' token </dev/tty || true; echo
  [[ -n "$token" ]] || detener "no se capturó el root token."

  vault_admin() { VAULT_TOKEN="$token" docker exec -e VAULT_TOKEN "$VAULT" vault "$@" </dev/null; }

  vault_admin token lookup >/dev/null 2>&1 ||
    detener "Vault rechazó el root token (si lo perdiste: docs/OPERACION.md, 6.4)."

  local ruta="auth/approle/role/${ROL_APPROLE}"
  local role_id respuesta secret_id accessor
  role_id="$(vault_admin read -field=role_id "$ruta/role-id" 2>/dev/null)" ||
    detener "no existe el AppRole ${ROL_APPROLE} (créalo con docs/OPERACION.md, 6.2)."
  respuesta="$(vault_admin write -f -format=json "$ruta/secret-id" 2>/dev/null)" ||
    detener "Vault no generó el secret_id."
  secret_id="$(sed -n 's/.*"secret_id": *"\([^"]*\)".*/\1/p' <<<"$respuesta")"
  accessor="$(sed -n 's/.*"secret_id_accessor": *"\([^"]*\)".*/\1/p' <<<"$respuesta")"
  [[ -n "$secret_id" && -n "$accessor" ]] || detener "respuesta inesperada de Vault al generar el secret_id."
  ok "secret_id nuevo generado para ${ROL_APPROLE}"

  export VAULT_ROLE_ID="$role_id" VAULT_SECRET_ID="$secret_id"
  cmd_liberar || detener "el servicio no arrancó con las credenciales nuevas; los secret_id anteriores siguen vigentes."

  # Los secret_id anteriores (incluido el que tengas guardado) dejan de servir si se revocan.
  local anteriores=() a
  while IFS= read -r a; do
    [[ -n "$a" && "$a" != "$accessor" ]] && anteriores+=("$a")
  done < <(vault_admin list -format=json "$ruta/secret-id" 2>/dev/null | grep -o '"[^"]*"' | tr -d '"')
  if (( ${#anteriores[@]} > 0 )); then
    local respuesta_usuario=""
    read -r -p "¿Revocar los ${#anteriores[@]} secret_id anteriores? Dejarán de funcionar [s/N]: " respuesta_usuario </dev/tty || true
    if [[ "$respuesta_usuario" =~ ^[sS]$ ]]; then
      for a in "${anteriores[@]}"; do
        vault_admin write "$ruta/secret-id-accessor/destroy" secret_id_accessor="$a" >/dev/null 2>&1 ||
          aviso "no se pudo revocar el accessor $a"
      done
      ok "secret_id anteriores revocados"
    else
      aviso "los secret_id anteriores siguen vigentes (revócalos después: docs/OPERACION.md, 9.6)"
    fi
  fi

  local mostrar=""
  read -r -p "¿Mostrar VAULT_ROLE_ID y VAULT_SECRET_ID para guardarlos en tu gestor de contraseñas? [s/N]: " mostrar </dev/tty || true
  if [[ "$mostrar" =~ ^[sS]$ ]]; then
    echo "  VAULT_ROLE_ID=$VAULT_ROLE_ID"
    echo "  VAULT_SECRET_ID=$VAULT_SECRET_ID"
    aviso "guárdalos y limpia la pantalla con: clear"
  fi
  unset token
}

cmd_estado() {
  docker compose ps
  titulo "Vault"
  docker exec "$VAULT" vault status 2>/dev/null | grep -E '^(Sealed|Version)' || aviso "Vault no responde"
  titulo "Últimas 24 h del reporteador (mensajes clave)"
  local logs claves
  logs="$(docker logs --since 24h "$CONTENEDOR" 2>&1 || true)"
  claves="$(grep -E "Scheduler activo|Evaluación de agentes|Reportes programados del día|enviado correctamente|Reportes PDF enviados|Aviso de reporte fallido|ERROR|WARN" <<<"$logs" || true)"
  if [[ -n "$claves" ]]; then tail -n 20 <<<"$claves"; else aviso "sin mensajes clave en las últimas 24 h"; fi
}

cmd_ayuda() {
  cat <<'EOF'
Uso: bash scripts/desplegar.sh <comando>

  verificar     Revisa requisitos: Docker, .env, certificados, MCP en 8080, salida SMTP, Vault y sesión.
  certificados  Crea la CA interna y el certificado de Vault en vault-certs/ (solo la primera vez).
  construir     Compila la imagen del reporteador.
  dry-run       Consulta el MCP real e imprime el reporte (no envía correo, no usa Vault).
  test-email    Envía un correo [PRUEBA] con datos ficticios a SMTP_TEST_TO.     (VAULT_* o servicio en marcha)
  run-once      Envía ahora el reporte real a SMTP_TO.                             (VAULT_* o servicio en marcha)
  pdf-dry-run [AAAA-MM-DD]
                Busca y genera los PDFs programados de hoy (o de esa fecha) vía MCP (no envía correo, no usa Vault).
  pdf-run-once  Envía ahora los PDFs programados de hoy a SMTP_TO.                (VAULT_* o servicio en marcha)
  liberar       Levanta o actualiza el servicio programado.                       (requiere VAULT_*)
  renovar-credenciales
                Con el root token de Vault: genera un secret_id nuevo, libera el servicio con él y
                (si confirmas) revoca los anteriores. Para cuando no tienes VAULT_* o Vault los rechaza.
  estado        Contenedores, estado de Vault y mensajes clave de las últimas 24 h.

Orden recomendado: verificar → construir → dry-run → pdf-dry-run → test-email → liberar
Guía completa: docs/DESPLIEGUE.md
EOF
}

case "${1:-ayuda}" in
  verificar)    cmd_verificar ;;
  certificados) cmd_certificados ;;
  construir)    cmd_construir ;;
  dry-run)      cmd_dry_run ;;
  test-email)   cmd_test_email ;;
  run-once)     cmd_run_once ;;
  pdf-dry-run)  cmd_pdf_dry_run "${2:-}" ;;
  pdf-run-once) cmd_pdf_run_once ;;
  liberar)      cmd_liberar ;;
  renovar-credenciales) cmd_renovar_credenciales ;;
  estado)       cmd_estado ;;
  ayuda|-h|--help) cmd_ayuda ;;
  *) cmd_ayuda; exit 1 ;;
esac
