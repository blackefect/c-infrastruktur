#!/bin/bash
# PVE Cloud Appliance als Docker-Container bauen und starten (auf einem Docker-Host, als root).
#
# Im geklonten Repository:
#   ./deploy.sh
#
# Ohne Klon, direkt aus dem privaten GitHub-Repository (Token mit Leserecht in /root/.github-token):
#   curl -fsSL -H "Authorization: Bearer $(cat /root/.github-token)" \
#     https://raw.githubusercontent.com/blackefect/C-Infrastruktur/main/deploy.sh \
#     | bash -s -- --token-file /root/.github-token
#
# Aktualisieren (neues Image bauen, Container neu erstellen; Daten und Einstellungen bleiben):
#   ./deploy.sh --update
#
# Netzwerk: Die Appliance verwendet die IP-Adresse des Docker-Hosts (HTTPS 443, HTTP 80 → HTTPS).
# Alle weiteren Einstellungen erfolgen beim ersten Aufruf im Einrichtungsassistenten der Weboberfläche.
#
# Optionen:
#   --update             bestehende Installation aktualisieren
#   --bind IP            nur auf dieser Adresse des Docker-Hosts lauschen (Standard: alle)
#   --https-port N       HTTPS-Port auf dem Docker-Host (Standard: 443)
#   --http-port N        HTTP-Port für die Weiterleitung (Standard: 80, 0 = aus)
#   --dir DIR            Installationsverzeichnis für docker-compose.yml/.env (Standard: /opt/pve-cloud)
#   --repo OWNER/NAME    GitHub-Repository (Standard: blackefect/C-Infrastruktur oder $PVE_CLOUD_REPO)
#   --ref NAME           Branch oder Tag (Standard: main)
#   --token-file DATEI   Fine-grained Token (nur dieses Repository, „Contents: Read-only“); alternativ $GITHUB_TOKEN
#   --ssh-key DATEI      SSH-Schlüssel, der im Repository als Deploy Key eingetragen ist (braucht git)
#   --local              Code neben diesem Skript verwenden (Standard, wenn vorhanden)

# Everything runs inside main(), so that bash has read the whole script before anything is
# executed – important for "curl … | bash", where stdin is the script itself.
main() {
  set -euo pipefail
  local REPO="${PVE_CLOUD_REPO:-blackefect/C-Infrastruktur}" REF=main TOKEN_FILE="" SSH_KEY="" LOCAL=0
  local UPDATE=0 BIND="" HTTPS_PORT=443 HTTP_PORT=80 DIR=/opt/pve-cloud
  die() { echo "FEHLER: $*" >&2; exit 1; }
  info() { echo "==> $*"; }
  while [ $# -gt 0 ]; do
    case "$1" in
      --update) UPDATE=1; shift ;;
      --bind) BIND="$2"; shift 2 ;;
      --https-port) HTTPS_PORT="$2"; shift 2 ;;
      --http-port) HTTP_PORT="$2"; shift 2 ;;
      --dir) DIR="$2"; shift 2 ;;
      --repo) REPO="$2"; shift 2 ;;
      --ref) REF="$2"; shift 2 ;;
      --token-file) TOKEN_FILE="$2"; shift 2 ;;
      --ssh-key) SSH_KEY="$2"; shift 2 ;;
      --local) LOCAL=1; shift ;;
      -h|--help)
        if [ -f "${BASH_SOURCE[0]:-}" ]; then sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; fi
        exit 0 ;;
      *) die "unbekannte Option: $1 (siehe --help)" ;;
    esac
  done
  [[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] && [ "$HTTPS_PORT" -ge 1 ] && [ "$HTTPS_PORT" -le 65535 ] || die "--https-port ungültig"
  [[ "$HTTP_PORT" =~ ^[0-9]+$ ]] && [ "$HTTP_PORT" -le 65535 ] || die "--http-port ungültig"
  [ -z "$BIND" ] || [[ "$BIND" =~ ^[0-9.]+$|^\[?[0-9A-Fa-f:]+\]?$ ]] || die "--bind: IP-Adresse angeben"
  [ "$(id -u)" = 0 ] || die "bitte als root ausführen (oder als Mitglied der Gruppe docker mit sudo)"
  command -v docker >/dev/null || die "Docker ist nicht installiert (Debian: apt install docker.io docker-compose)"
  docker info >/dev/null 2>&1 || die "der Docker-Dienst läuft nicht"
  local -a COMPOSE
  if docker compose version >/dev/null 2>&1; then COMPOSE=(docker compose)
  elif command -v docker-compose >/dev/null; then COMPOSE=(docker-compose)
  else die "Docker Compose fehlt (Debian: apt install docker-compose)"; fi

  # ------------------------------------------------------------ source
  local HERE="" SRC=""
  case "${BASH_SOURCE[0]:-}" in
    */*) HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true) ;;
    ?*) [ -f "${BASH_SOURCE[0]}" ] && HERE=$(pwd) ;;
  esac
  WORK=$(mktemp -d /tmp/pve-cloud-src.XXXXXX)   # global: the EXIT trap runs outside main()
  trap 'rm -rf "${WORK:-}"' EXIT
  if [ -n "$HERE" ] && [ -f "$HERE/Dockerfile" ] && [ -f "$HERE/app/server.py" ] \
     && { [ "$LOCAL" = 1 ] || [ -z "$TOKEN_FILE$SSH_KEY${GITHUB_TOKEN:-}" ]; }; then
    SRC="$HERE"
    info "Verwende den Code in $SRC"
  else
    [ "$LOCAL" = 1 ] && die "--local: neben diesem Skript liegt kein vollständiger Quellbaum"
    [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "--repo im Format OWNER/NAME angeben"
    SRC="$WORK/src"
    mkdir -p "$SRC"
    if [ -n "$SSH_KEY" ]; then
      command -v git >/dev/null || die "--ssh-key braucht git (apt install git)"
      [ -r "$SSH_KEY" ] || die "SSH-Schlüssel $SSH_KEY nicht lesbar"
      # GitHub's published SSH host keys (https://api.github.com/meta), no trust-on-first-use
      cat > "$WORK/known_hosts" <<'KEYS'
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=
KEYS
      info "Lade $REPO ($REF) per SSH"
      GIT_SSH_COMMAND="ssh -i $(printf %q "$SSH_KEY") -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$WORK/known_hosts" \
        git clone -q --depth 1 --branch "$REF" "git@github.com:$REPO.git" "$SRC" || die "Klonen fehlgeschlagen (Deploy Key eingetragen?)"
    else
      local TOKEN="${GITHUB_TOKEN:-}"
      if [ -n "$TOKEN_FILE" ]; then
        [ -r "$TOKEN_FILE" ] || die "Token-Datei $TOKEN_FILE nicht lesbar"
        TOKEN=$(tr -d ' \r\n' < "$TOKEN_FILE")
      fi
      local -a AUTH=()
      if [ -n "$TOKEN" ]; then
        (umask 077; printf 'Authorization: Bearer %s\n' "$TOKEN" > "$WORK/auth")  # not visible in the process list
        AUTH=(-H "@$WORK/auth")
      fi
      info "Lade $REPO ($REF) über die GitHub-API"
      local CODE
      CODE=$(curl -sSL "${AUTH[@]}" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
        -o "$WORK/src.tar.gz" -w "%{http_code}" "https://api.github.com/repos/$REPO/tarball/$REF") || die "Download fehlgeschlagen"
      case "$CODE" in
        200) ;;
        401) die "GitHub: Token ungültig oder abgelaufen" ;;
        404) die "GitHub: $REPO@$REF nicht gefunden – bei einem privaten Repository Token angeben (--token-file)" ;;
        *) die "GitHub antwortet mit HTTP $CODE" ;;
      esac
      tar -xzf "$WORK/src.tar.gz" -C "$SRC" --strip-components=1 --no-same-owner
    fi
    [ -f "$SRC/Dockerfile" ] && [ -f "$SRC/app/server.py" ] || die "das Repository enthält keine PVE Cloud Appliance"
  fi
  local VERSION
  VERSION=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$SRC/app/server.py")
  [ -n "$VERSION" ] || die "Version nicht gefunden"

  # ------------------------------------------------------------ existing installation?
  local EXISTS=0
  docker container inspect pve-cloud >/dev/null 2>&1 && EXISTS=1
  if [ "$EXISTS" = 1 ] && [ "$UPDATE" != 1 ]; then
    die "es gibt bereits einen Container „pve-cloud“ – zum Aktualisieren --update angeben"
  fi
  if [ "$UPDATE" = 1 ] && [ "$EXISTS" != 1 ]; then
    info "Kein bestehender Container gefunden – es wird neu installiert"
  fi

  # ------------------------------------------------------------ build
  if [ -f "$SRC/tests/run.py" ] && command -v python3 >/dev/null && command -v openssl >/dev/null; then
    python3 -I "$SRC/tests/run.py" >/dev/null || die "die Tests schlagen fehl – kein Image gebaut"
  fi
  info "Baue Image pve-cloud-appliance:$VERSION"
  docker build -q --pull --build-arg "VERSION=$VERSION" -t "pve-cloud-appliance:$VERSION" -t pve-cloud-appliance:latest "$SRC" >/dev/null \
    || die "der Image-Build ist fehlgeschlagen (docker build ohne -q zeigt Details)"

  # ------------------------------------------------------------ compose project
  install -d -m 0755 "$DIR"
  install -m 0644 "$SRC/docker-compose.yml" "$DIR/docker-compose.yml"
  if [ ! -f "$DIR/.env" ] || [ "$UPDATE" != 1 ]; then
    local B=""
    [ -n "$BIND" ] && B="${BIND}:"
    {
      echo "# PVE Cloud Appliance – Einstellungen des Docker-Hosts (alles Weitere in der Weboberfläche)"
      echo "PVE_CLOUD_HTTPS=${B}${HTTPS_PORT}"
      if [ "$HTTP_PORT" != 0 ]; then echo "PVE_CLOUD_HTTP=${B}${HTTP_PORT}"; else echo "PVE_CLOUD_HTTP=127.0.0.1:0"; fi
      echo "PVE_CLOUD_PUBLIC_PORT=${HTTPS_PORT}"
      echo "PVE_CLOUD_TAG=${VERSION}"
      echo "TZ=$(cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value 2>/dev/null || echo Europe/Berlin)"
    } > "$DIR/.env"
  else
    sed -i "s/^PVE_CLOUD_TAG=.*/PVE_CLOUD_TAG=${VERSION}/" "$DIR/.env"
  fi
  info "Starte den Container"
  "${COMPOSE[@]}" --project-directory "$DIR" -f "$DIR/docker-compose.yml" up -d --force-recreate --remove-orphans >/dev/null

  local STATE=""
  for _ in $(seq 1 60); do
    STATE=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' pve-cloud 2>/dev/null || true)
    [ "$STATE" = healthy ] && break
    sleep 2
  done
  if [ "$STATE" != healthy ]; then
    docker logs --tail 30 pve-cloud >&2 || true
    die "die Appliance meldet sich nicht als bereit (Status: ${STATE:-?})"
  fi
  local CODE_SETUP FP
  CODE_SETUP=$(docker exec pve-cloud cat /data/setup-code 2>/dev/null || true)
  FP=$(docker exec pve-cloud openssl x509 -in /data/tls/cert.pem -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
  docker image prune -f --filter "label=org.opencontainers.image.title=PVE Cloud Appliance" >/dev/null 2>&1 || true

  local ADDR="${BIND:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
  local URL="https://${ADDR:-<IP-Adresse>}$([ "$HTTPS_PORT" != 443 ] && echo ":$HTTPS_PORT")/"
  echo
  echo "Fertig: PVE Cloud Appliance $VERSION läuft als Docker-Container „pve-cloud“."
  echo
  echo "  Adresse            $URL"
  echo "  Zertifikat         ${FP:-?}"
  if [ -n "$CODE_SETUP" ]; then
    echo "  Einrichtungscode   $CODE_SETUP"
    echo
    echo "Beim ersten Aufruf führt der Einrichtungsassistent durch alle Einstellungen"
    echo "(Administrator, Name, Zertifikat, erster Proxmox-VE-Host) – oder stellt eine Sicherung wieder her."
  else
    echo
    echo "Die Appliance ist bereits eingerichtet; Daten und Einstellungen wurden übernommen."
  fi
  echo "Verwaltung: cd $DIR && ${COMPOSE[*]} logs|restart|down   ·   Daten: Docker-Volume pve-cloud-data"
}

main "$@"
