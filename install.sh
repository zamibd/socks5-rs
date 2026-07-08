#!/usr/bin/env bash
# socks5-rs — full A-to-Z installer from GitHub Releases.
#
# Downloads the correct binary for this OS/arch, creates the service user,
# writes config + secrets, configures firewall (Linux), installs systemd or
# launchd, and starts the server.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/zamibd/socks5-rs/main/install.sh | sudo bash
#   sudo ./install.sh [--version 1.0.1] [--admin-password 'secret']
#
# Environment (optional):
#   SOCKS5_REPO=zamibd/socks5-rs
#   SOCKS5_VERSION=1.0.1          # default: latest release tag
#   SOCKS5_ADMIN_PASSWORD=...     # default: random
#   SOCKS5_PROXY_USER=proxy       # optional SOCKS5 user created in DB
#   SOCKS5_PROXY_PASSWORD=...     # default: random if user set
#   SOCKS5_UDP_ADVERTISED_IP=...  # public IP for UDP/VoIP behind NAT (optional)
#   SOCKS5_UDP_RELAY_PORT_MIN=41000
#   SOCKS5_UDP_RELAY_PORT_MAX=41010
#   SOCKS5_REVERSE_PROXY=1        # install nginx reverse proxy for the dashboard
#   SOCKS5_PROXY_DOMAIN=proxy.example.com   # enables HTTPS via Let's Encrypt
#   SOCKS5_PROXY_EMAIL=admin@example.com    # certbot registration email
#   SOCKS5_PROXY_HTTP_PORT=80
#   SOCKS5_SOCKS_TLS=1            # wrap the SOCKS5 listener in TLS (SOCKS-over-TLS)
#   SOCKS5_SOCKS_TLS_CERT=/path/fullchain.pem   # bring-your-own cert (optional)
#   SOCKS5_SOCKS_TLS_KEY=/path/privkey.pem      # bring-your-own key (optional)
#   SOCKS5_SOCKS_TLS_CLIENT_CA=/path/ca.pem     # require client certs (mTLS, optional)
#
set -euo pipefail

readonly APP=socks5-rs
readonly BIN_PATH=/usr/local/bin/socks5-rs
readonly CONFIG_DIR=/etc/socks5
readonly CONFIG_FILE="${CONFIG_DIR}/config.yaml"
readonly ENV_FILE="${CONFIG_DIR}/socks5.env"
readonly DATA_DIR=/var/lib/socks5
readonly LOG_DIR=/var/log/socks5
readonly DASHBOARD_DIR=/usr/share/socks5/dashboard
readonly RUN_DIR=/run/socks5
readonly SYSTEMD_UNIT=/etc/systemd/system/socks5-rs.service
readonly LAUNCHD_PLIST=/Library/LaunchDaemons/com.socks5-rs.server.plist
readonly SOCKS_TLS_CERT_DST="${CONFIG_DIR}/socks-tls.crt"
readonly SOCKS_TLS_KEY_DST="${CONFIG_DIR}/socks-tls.key"
readonly SOCKS_TLS_CA_DST="${CONFIG_DIR}/socks-tls-client-ca.crt"

REPO="${SOCKS5_REPO:-zamibd/socks5-rs}"
VERSION="${SOCKS5_VERSION:-}"
ADMIN_PASSWORD="${SOCKS5_ADMIN_PASSWORD:-}"
PROXY_USER="${SOCKS5_PROXY_USER:-}"
PROXY_PASSWORD="${SOCKS5_PROXY_PASSWORD:-}"
SOCKS_PORT="${SOCKS5_PORT:-1080}"
UDP_ADVERTISED_IP="${SOCKS5_UDP_ADVERTISED_IP:-}"
UDP_PORT_MIN="${SOCKS5_UDP_RELAY_PORT_MIN:-41000}"
UDP_PORT_MAX="${SOCKS5_UDP_RELAY_PORT_MAX:-41010}"
REVERSE_PROXY="${SOCKS5_REVERSE_PROXY:-0}"
PROXY_DOMAIN="${SOCKS5_PROXY_DOMAIN:-}"
PROXY_EMAIL="${SOCKS5_PROXY_EMAIL:-}"
PROXY_HTTP_PORT="${SOCKS5_PROXY_HTTP_PORT:-80}"
SOCKS_TLS="${SOCKS5_SOCKS_TLS:-0}"
SOCKS_TLS_CERT="${SOCKS5_SOCKS_TLS_CERT:-}"
SOCKS_TLS_KEY="${SOCKS5_SOCKS_TLS_KEY:-}"
SOCKS_TLS_CLIENT_CA="${SOCKS5_SOCKS_TLS_CLIENT_CA:-}"
SOCKS_TLS_MODE=""
PKG_MGR=""
PROXY_TLS=0
SKIP_FIREWALL=0
SKIP_SERVICE=0
DRY_RUN=0

STAGING_DIR=""
CREDS_FILE=""
JWT_SECRET=""
ADMIN_HASH=""
DASHBOARD_INSTALLED=0
GENERATED_ADMIN_PASSWORD=""
GENERATED_PROXY_PASSWORD=""

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!>\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
socks5-rs installer — download release, configure, firewall, systemd/launchd.

Options:
  --version TAG           Release tag (default: latest GitHub release)
  --repo OWNER/NAME       GitHub repository (default: zamibd/socks5-rs)
  --admin-password PASS   Dashboard/API admin password (default: random)
  --proxy-user NAME       Create a SOCKS5 user in the database
  --proxy-password PASS   Password for --proxy-user (default: random)
  --socks-port PORT       SOCKS5 listen port (default: 1080)
  --udp-advertised-ip IP  Public IP advertised to UDP/VoIP clients (behind NAT)
  --udp-port-min PORT     Lowest UDP relay port (default: 41000)
  --udp-port-max PORT     Highest UDP relay port (default: 41010)
  --reverse-proxy         Install an nginx reverse proxy for the dashboard/API
  --proxy-domain DOMAIN   Serve the dashboard on DOMAIN (implies --reverse-proxy;
                          enables HTTPS via Let's Encrypt/certbot when reachable)
  --proxy-email EMAIL     Email for Let's Encrypt registration (with --proxy-domain)
  --proxy-http-port PORT  nginx HTTP listen port (default: 80)
  --socks-tls             Wrap the SOCKS5 listener in TLS (SOCKS-over-TLS). Sets
                          tls.enabled and provisions a cert automatically: reuses
                          the Let's Encrypt cert when --proxy-domain is given,
                          otherwise generates a self-signed cert.
  --socks-tls-cert FILE   Bring-your-own cert chain (PEM); implies --socks-tls
  --socks-tls-key FILE    Bring-your-own private key (PEM); implies --socks-tls
  --socks-tls-client-ca FILE  Require+verify client certs (mTLS); implies --socks-tls
  --skip-firewall         Do not configure ufw/firewalld/iptables
  --skip-service          Install files only; do not enable/start the service
  --dry-run               Print actions without changing the system
  -h, --help              Show this help

Examples:
  sudo ./install.sh
  sudo ./install.sh --version 1.0.1 --proxy-user alice
  sudo ./install.sh --reverse-proxy                       # dashboard on http://SERVER/
  sudo ./install.sh --proxy-domain proxy.example.com \
                    --proxy-email admin@example.com       # dashboard on https://DOMAIN/
  sudo ./install.sh --socks-tls                           # SOCKS-over-TLS (self-signed)
  sudo ./install.sh --proxy-domain proxy.example.com \
                    --proxy-email admin@example.com \
                    --socks-tls                            # SOCKS-over-TLS reusing LE cert
  make setup
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2 ;;
    --proxy-user) PROXY_USER="$2"; shift 2 ;;
    --proxy-password) PROXY_PASSWORD="$2"; shift 2 ;;
    --socks-port) SOCKS_PORT="$2"; shift 2 ;;
    --udp-advertised-ip) UDP_ADVERTISED_IP="$2"; shift 2 ;;
    --udp-port-min) UDP_PORT_MIN="$2"; shift 2 ;;
    --udp-port-max) UDP_PORT_MAX="$2"; shift 2 ;;
    --reverse-proxy) REVERSE_PROXY=1; shift ;;
    --proxy-domain) PROXY_DOMAIN="$2"; REVERSE_PROXY=1; shift 2 ;;
    --proxy-email) PROXY_EMAIL="$2"; shift 2 ;;
    --proxy-http-port) PROXY_HTTP_PORT="$2"; shift 2 ;;
    --socks-tls) SOCKS_TLS=1; shift ;;
    --socks-tls-cert) SOCKS_TLS_CERT="$2"; SOCKS_TLS=1; shift 2 ;;
    --socks-tls-key) SOCKS_TLS_KEY="$2"; SOCKS_TLS=1; shift 2 ;;
    --socks-tls-client-ca) SOCKS_TLS_CLIENT_CA="$2"; SOCKS_TLS=1; shift 2 ;;
    --skip-firewall) SKIP_FIREWALL=1; shift ;;
    --skip-service) SKIP_SERVICE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "run as root: sudo $0"
}

detect_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}/${arch}" in
    Linux/x86_64|Linux/amd64)   PLATFORM=linux;  TARGET=x86_64-unknown-linux-gnu;  ARCHIVE_EXT=tar.gz ;;
    Linux/aarch64|Linux/arm64)  PLATFORM=linux;  TARGET=aarch64-unknown-linux-gnu; ARCHIVE_EXT=tar.gz ;;
    Linux/armv7l|Linux/armv6l) warn "armv7 Linux: no release binary; build from source or use Docker"; exit 1 ;;
    Darwin/x86_64)            PLATFORM=macos;  TARGET=x86_64-apple-darwin;     ARCHIVE_EXT=tar.gz ;;
    Darwin/arm64)             PLATFORM=macos;  TARGET=aarch64-apple-darwin;    ARCHIVE_EXT=tar.gz ;;
    MINGW*|MSYS*|CYGWIN*)     PLATFORM=windows; TARGET=x86_64-pc-windows-msvc; ARCHIVE_EXT=zip ;;
    *) die "unsupported platform: ${os}/${arch}" ;;
  esac
}

github_api() {
  curl -fsSL -H "Accept: application/vnd.github+json" \
    -H "User-Agent: socks5-rs-installer" \
    "https://api.github.com/$1"
}

resolve_version() {
  if [[ -n "$VERSION" ]]; then
    return
  fi
  need_cmd curl
  VERSION="$(github_api "repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  [[ -n "$VERSION" ]] || die "could not determine latest release for ${REPO}"
  log "latest release: ${VERSION}"
}

download_release() {
  need_cmd curl
  need_cmd tar
  local asset url
  asset="${APP}-${VERSION}-${TARGET}.${ARCHIVE_EXT}"
  url="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
  STAGING_DIR="$(mktemp -d)"
  trap 'rm -rf "${STAGING_DIR:-}"' EXIT

  log "downloading ${url}"
  run curl -fsSL -o "${STAGING_DIR}/${asset}" "$url"

  log "extracting ${asset}"
  if [[ "$ARCHIVE_EXT" == zip ]]; then
    need_cmd unzip
    run unzip -q "${STAGING_DIR}/${asset}" -d "${STAGING_DIR}/extract"
  else
    run tar xzf "${STAGING_DIR}/${asset}" -C "${STAGING_DIR}"
  fi

  # Release archives contain a single top-level directory.
  EXTRACT_DIR="$(find "${STAGING_DIR}" -mindepth 1 -maxdepth 1 -type d | head -1)"
  [[ -n "${EXTRACT_DIR:-}" ]] || die "unexpected archive layout"
  RELEASE_BIN="${EXTRACT_DIR}/${APP}"
  [[ "$ARCHIVE_EXT" == zip ]] && RELEASE_BIN="${EXTRACT_DIR}/${APP}.exe"
  [[ -f "$RELEASE_BIN" ]] || die "binary not found in release archive"
}

generate_secrets() {
  need_cmd openssl
  JWT_SECRET="$(openssl rand -hex 32)"
  if [[ -z "$ADMIN_PASSWORD" ]]; then
    GENERATED_ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)"
    ADMIN_PASSWORD="$GENERATED_ADMIN_PASSWORD"
  fi
  if [[ -n "$PROXY_USER" && -z "$PROXY_PASSWORD" ]]; then
    GENERATED_PROXY_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 16)"
    PROXY_PASSWORD="$GENERATED_PROXY_PASSWORD"
  fi
}

install_binary() {
  log "installing binary to ${BIN_PATH}"
  run install -d -m 0755 /usr/local/bin
  run install -m 0755 "$RELEASE_BIN" "$BIN_PATH"
}

install_dashboard() {
  local src="${EXTRACT_DIR}/dashboard"
  if [[ ! -d "$src" ]]; then
    warn "release archive has no dashboard; API will run without a web UI"
    return
  fi
  log "installing admin dashboard to ${DASHBOARD_DIR}"
  run install -d -m 0755 "$(dirname "$DASHBOARD_DIR")"
  run rm -rf "$DASHBOARD_DIR"
  run cp -r "$src" "$DASHBOARD_DIR"
  run chmod -R a+rX "$DASHBOARD_DIR"
  DASHBOARD_INSTALLED=1
}

install_cert_file() {
  # install_cert_file SRC DST MODE — copy a PEM into place owned by root:socks5.
  local src="$1" dst="$2" mode="$3"
  if [[ "$PLATFORM" == macos ]]; then
    run install -m "$mode" -o socks5 -g socks5 "$src" "$dst"
  else
    run install -m "$mode" -o root -g socks5 "$src" "$dst"
  fi
}

generate_self_signed_socks_cert() {
  need_cmd openssl
  local cn san
  cn="${PROXY_DOMAIN:-$(hostname -f 2>/dev/null || hostname 2>/dev/null)}"
  cn="${cn:-socks5-rs}"
  san=""
  [[ -n "$PROXY_DOMAIN" ]] && san="DNS:${PROXY_DOMAIN}"
  if [[ -n "$UDP_ADVERTISED_IP" ]]; then
    [[ -n "$san" ]] && san="${san},"
    san="${san}IP:${UDP_ADVERTISED_IP}"
  fi
  [[ -z "$san" ]] && san="DNS:${cn}"
  log "generating self-signed SOCKS TLS certificate (CN=${cn}, SAN=${san})"
  run openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$SOCKS_TLS_KEY_DST" -out "$SOCKS_TLS_CERT_DST" \
    -subj "/CN=${cn}" -addext "subjectAltName=${san}"
  if [[ "$PLATFORM" == macos ]]; then
    run chown socks5:socks5 "$SOCKS_TLS_CERT_DST" "$SOCKS_TLS_KEY_DST"
  else
    run chown root:socks5 "$SOCKS_TLS_CERT_DST" "$SOCKS_TLS_KEY_DST"
  fi
  run chmod 0640 "$SOCKS_TLS_CERT_DST" "$SOCKS_TLS_KEY_DST"
  SOCKS_TLS_MODE="self-signed"
}

# Lay down SOCKS TLS material before the service starts. Priority:
#   1. bring-your-own cert/key (--socks-tls-cert/--socks-tls-key)
#   2. self-signed (default; also bootstraps before Let's Encrypt is available)
# When --proxy-domain is set, setup_reverse_proxy later swaps in the LE cert.
provision_socks_tls_cert() {
  [[ "$SOCKS_TLS" -eq 1 ]] || return
  if [[ -n "$SOCKS_TLS_CLIENT_CA" ]]; then
    [[ -f "$SOCKS_TLS_CLIENT_CA" ]] || die "client CA not found: ${SOCKS_TLS_CLIENT_CA}"
    install_cert_file "$SOCKS_TLS_CLIENT_CA" "$SOCKS_TLS_CA_DST" 0640
  fi
  if [[ -n "$SOCKS_TLS_CERT" || -n "$SOCKS_TLS_KEY" ]]; then
    [[ -n "$SOCKS_TLS_CERT" && -n "$SOCKS_TLS_KEY" ]] || \
      die "provide both --socks-tls-cert and --socks-tls-key"
    [[ -f "$SOCKS_TLS_CERT" ]] || die "cert not found: ${SOCKS_TLS_CERT}"
    [[ -f "$SOCKS_TLS_KEY" ]]  || die "key not found: ${SOCKS_TLS_KEY}"
    log "installing provided SOCKS TLS certificate"
    install_cert_file "$SOCKS_TLS_CERT" "$SOCKS_TLS_CERT_DST" 0640
    install_cert_file "$SOCKS_TLS_KEY" "$SOCKS_TLS_KEY_DST" 0640
    SOCKS_TLS_MODE="provided cert"
    return
  fi
  generate_self_signed_socks_cert
}

install_socks_tls_renew_hook() {
  local hook_dir=/etc/letsencrypt/renewal-hooks/deploy
  local hook="${hook_dir}/socks5-rs-tls.sh"
  run install -d -m 0755 "$hook_dir"
  log "installing certbot deploy hook to sync renewed cert to SOCKS TLS"
  run tee "$hook" >/dev/null <<EOF
#!/usr/bin/env bash
# Auto-generated by socks5-rs install.sh: sync the renewed Let's Encrypt cert
# into the SOCKS TLS location and reload the service.
set -e
live="/etc/letsencrypt/live/${PROXY_DOMAIN}"
install -m 0640 -o root -g socks5 "\${live}/fullchain.pem" "${SOCKS_TLS_CERT_DST}"
install -m 0640 -o root -g socks5 "\${live}/privkey.pem" "${SOCKS_TLS_KEY_DST}"
systemctl reload socks5-rs 2>/dev/null || systemctl restart socks5-rs 2>/dev/null || true
EOF
  run chmod 0755 "$hook"
}

# After certbot succeeds, replace the bootstrap cert with the LE cert and reload.
sync_socks_tls_from_letsencrypt() {
  [[ "$SOCKS_TLS" -eq 1 ]] || return
  local live="/etc/letsencrypt/live/${PROXY_DOMAIN}"
  if [[ "$DRY_RUN" -eq 0 && ! -f "${live}/fullchain.pem" ]]; then
    warn "Let's Encrypt cert not found for SOCKS TLS; keeping ${SOCKS_TLS_MODE} cert"
    return
  fi
  log "using Let's Encrypt certificate for SOCKS TLS"
  install_cert_file "${live}/fullchain.pem" "$SOCKS_TLS_CERT_DST" 0640
  install_cert_file "${live}/privkey.pem" "$SOCKS_TLS_KEY_DST" 0640
  SOCKS_TLS_MODE="Let's Encrypt"
  install_socks_tls_renew_hook
  run systemctl reload socks5-rs 2>/dev/null || run systemctl restart socks5-rs 2>/dev/null || true
}

setup_user_linux() {
  log "creating system user and directories"
  if ! id socks5 &>/dev/null; then
    run groupadd --system socks5
    run useradd --system --gid socks5 --no-create-home --shell /usr/sbin/nologin socks5
  fi
  run install -d -m 0750 -o socks5 -g socks5 "$DATA_DIR" "$LOG_DIR"
  run install -d -m 0755 "$CONFIG_DIR"
}

setup_user_macos() {
  log "creating directories (macOS)"
  if ! dscl . -read /Users/socks5 &>/dev/null 2>&1; then
    run dscl . -create /Users/socks5
    run dscl . -create /Users/socks5 UniqueID 535
    run dscl . -create /Users/socks5 PrimaryGroupID 535
    run dscl . -create /Groups/socks5
    run dscl . -create /Groups/socks5 PrimaryGroupID 535
    run dscl . -append /Groups/socks5 GroupMembership socks5
    run dscl . -create /Users/socks5 UserShell /usr/sbin/nologin
    run dscl . -create /Users/socks5 NFSHomeDirectory /var/empty
  fi
  run install -d -m 0750 -o socks5 -g socks5 "$DATA_DIR" "$LOG_DIR"
  run install -d -m 0755 "$CONFIG_DIR"
}

write_config() {
  log "writing ${CONFIG_FILE}"
  local udp_adv_yaml="null"
  [[ -n "$UDP_ADVERTISED_IP" ]] && udp_adv_yaml="\"${UDP_ADVERTISED_IP}\""
  local dashboard_yaml="null"
  [[ "$DASHBOARD_INSTALLED" -eq 1 ]] && dashboard_yaml="\"${DASHBOARD_DIR}\""
  local tls_enabled_yaml="false" tls_cert_yaml="null" tls_key_yaml="null"
  local tls_client_cert_yaml="false" tls_client_ca_yaml="null"
  if [[ "$SOCKS_TLS" -eq 1 ]]; then
    tls_enabled_yaml="true"
    tls_cert_yaml="\"${SOCKS_TLS_CERT_DST}\""
    tls_key_yaml="\"${SOCKS_TLS_KEY_DST}\""
    if [[ -n "$SOCKS_TLS_CLIENT_CA" ]]; then
      tls_client_cert_yaml="true"
      tls_client_ca_yaml="\"${SOCKS_TLS_CA_DST}\""
    fi
  fi
  run tee "$CONFIG_FILE" >/dev/null <<EOF
# Generated by install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Secrets live in ${ENV_FILE} (EnvironmentFile).

server:
  listen: "0.0.0.0:${SOCKS_PORT}"
  workers: 0
  reuse_port: true
  tcp_keepalive: true
  tcp_keepalive_time: 60s
  tcp_nodelay: true
  handshake_timeout: 10s
  connect_timeout: 10s
  idle_timeout: 300s
  max_connections: 1000000
  buffer_size: 32768
  buffer_pool_size: 1024

auth:
  allow_no_auth: false
  enable_userpass: true
  enable_gssapi: false
  static_users: []

dns:
  local_resolution: true
  servers: []
  cache: true
  cache_size: 10000
  timeout: 5s
  happy_eyeballs: true
  happy_eyeballs_delay: 250ms

acl:
  allow_cidrs: []
  deny_cidrs: []
  deny_dst_cidrs:
    - "127.0.0.0/8"
    - "169.254.0.0/16"
  deny_dst_ports: []
  geoip_db: null
  allow_countries: []
  deny_countries: []

rate_limit:
  enabled: true
  per_ip_per_second: 50
  burst: 100

brute_force:
  enabled: true
  max_failures: 5
  window: 60s
  ban_duration: 600s
  ban_log: null

tls:
  enabled: ${tls_enabled_yaml}
  cert: ${tls_cert_yaml}
  key: ${tls_key_yaml}
  require_client_cert: ${tls_client_cert_yaml}
  client_ca: ${tls_client_ca_yaml}

logging:
  level: info
  format: json
  directory: ${LOG_DIR}
  file_prefix: socks5

api:
  enabled: true
  listen: "127.0.0.1:8080"
  jwt_secret: "set-via-environment-file"
  jwt_ttl: 3600s
  api_keys: []
  dashboard_dir: ${dashboard_yaml}
  admin_username: admin
  admin_password_hash: null

metrics:
  enabled: true
  listen: "127.0.0.1:9090"

database:
  enabled: true
  driver: sqlite
  url: "sqlite://${DATA_DIR}/socks5.db?mode=rwc"
  max_connections: 20
  min_connections: 2
  acquire_timeout: 10s
  auto_migrate: true

udp:
  enabled: true
  max_packet_size: 65507
  session_timeout: 60s
  full_cone: true
  # Public IP advertised to UDP/VoIP clients (required behind NAT). null = use
  # the relay bind IP, which is correct for a server with a public IP directly.
  advertised_ip: ${udp_adv_yaml}
  # Fixed relay port range so firewalls can open it (see setup_firewall_linux).
  relay_port_min: ${UDP_PORT_MIN}
  relay_port_max: ${UDP_PORT_MAX}
EOF
  run chown root:socks5 "$CONFIG_FILE"
  run chmod 0640 "$CONFIG_FILE"
}

write_env_file() {
  log "generating admin password hash"
  ADMIN_HASH="$("$BIN_PATH" hash-password "$ADMIN_PASSWORD")"
  log "writing ${ENV_FILE}"
  run tee "$ENV_FILE" >/dev/null <<EOF
# Generated by install.sh — keep mode 0600.
SOCKS5_JWT_SECRET=${JWT_SECRET}
SOCKS5_ADMIN_PASSWORD_HASH=${ADMIN_HASH}
SOCKS5_DATABASE_URL=sqlite://${DATA_DIR}/socks5.db?mode=rwc
RUST_LOG=info
EOF
  run chown root:socks5 "$ENV_FILE"
  run chmod 0600 "$ENV_FILE"
}

install_systemd() {
  log "installing systemd unit ${SYSTEMD_UNIT}"
  run tee "$SYSTEMD_UNIT" >/dev/null <<EOF
[Unit]
Description=socks5-rs enterprise SOCKS5 proxy server
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=socks5
Group=socks5
ExecStart=${BIN_PATH} --config ${CONFIG_FILE} start --pid-file ${RUN_DIR}/socks5.pid
ExecReload=/bin/kill -HUP \$MAINPID
KillSignal=SIGTERM
TimeoutStopSec=40
Restart=on-failure
RestartSec=2s
EnvironmentFile=-${ENV_FILE}
Environment=RUST_LOG=info
RuntimeDirectory=socks5
StateDirectory=socks5
LogsDirectory=socks5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
ReadWritePaths=${DATA_DIR} ${RUN_DIR} ${LOG_DIR}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  run systemctl daemon-reload
  if [[ "$SKIP_SERVICE" -eq 0 ]]; then
    run systemctl enable --now socks5-rs
  fi
}

install_launchd() {
  log "installing launchd plist ${LAUNCHD_PLIST}"
  run tee "$LAUNCHD_PLIST" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.socks5-rs.server</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BIN_PATH}</string>
    <string>--config</string><string>${CONFIG_FILE}</string>
    <string>start</string>
    <string>--pid-file</string><string>${DATA_DIR}/socks5.pid</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>SOCKS5_JWT_SECRET</key><string>${JWT_SECRET}</string>
    <key>SOCKS5_ADMIN_PASSWORD_HASH</key><string>${ADMIN_HASH}</string>
    <key>SOCKS5_DATABASE_URL</key><string>sqlite://${DATA_DIR}/socks5.db?mode=rwc</string>
    <key>RUST_LOG</key><string>info</string>
  </dict>
  <key>UserName</key><string>socks5</string>
  <key>GroupName</key><string>socks5</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${LOG_DIR}/stdout.log</string>
  <key>StandardErrorPath</key><string>${LOG_DIR}/stderr.log</string>
</dict>
</plist>
EOF
  run chown root:wheel "$LAUNCHD_PLIST"
  run chmod 0644 "$LAUNCHD_PLIST"
  if [[ "$SKIP_SERVICE" -eq 0 ]]; then
    run launchctl bootout system/com.socks5-rs.server 2>/dev/null || true
    run launchctl bootstrap system "$LAUNCHD_PLIST"
    run launchctl enable system/com.socks5-rs.server
    run launchctl kickstart -k system/com.socks5-rs.server
  fi
}

# firewall_allow SPEC PROTO COMMENT
#   SPEC is a single port (80) or a range (41000:41010, colon form).
#   Detects the active firewall tool and opens the port/range idempotently.
firewall_allow() {
  [[ "$SKIP_FIREWALL" -eq 1 ]] && return
  local spec="$1" proto="$2" comment="$3"
  local fw_spec="${spec/:/-}"   # firewalld uses a dash for ranges
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    run ufw allow "${spec}/${proto}" comment "$comment"
    log "ufw: allowed ${spec}/${proto}"
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    run firewall-cmd --permanent --add-port="${fw_spec}/${proto}"
    run firewall-cmd --reload
    log "firewalld: allowed ${fw_spec}/${proto}"
  elif command -v iptables >/dev/null 2>&1; then
    if ! iptables -C INPUT -p "$proto" --dport "$spec" -j ACCEPT 2>/dev/null; then
      run iptables -I INPUT -p "$proto" --dport "$spec" -j ACCEPT
      warn "iptables rule added for ${spec}/${proto} (not persistent — install iptables-persistent)"
    fi
  else
    warn "no active firewall tool found; ensure ${spec}/${proto} is reachable"
  fi
}

setup_firewall_linux() {
  [[ "$SKIP_FIREWALL" -eq 1 ]] && { warn "skipping firewall configuration"; return; }
  log "configuring firewall (SOCKS5 ${SOCKS_PORT}/tcp + UDP relay ${UDP_PORT_MIN}-${UDP_PORT_MAX}/udp; API/metrics bound to 127.0.0.1)"
  firewall_allow "${SOCKS_PORT}" tcp 'socks5-rs SOCKS5'
  firewall_allow "${UDP_PORT_MIN}:${UDP_PORT_MAX}" udp 'socks5-rs UDP relay'
}

detect_pkg_mgr() {
  local m
  for m in apt-get dnf yum apk zypper pacman; do
    command -v "$m" >/dev/null 2>&1 && { PKG_MGR="$m"; return; }
  done
  PKG_MGR=""
}

pkg_install() {
  case "$PKG_MGR" in
    apt-get) run env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf)     run dnf install -y "$@" ;;
    yum)     run yum install -y "$@" ;;
    apk)     run apk add --no-cache "$@" ;;
    zypper)  run zypper --non-interactive install "$@" ;;
    pacman)  run pacman -Sy --noconfirm "$@" ;;
    *)       return 1 ;;
  esac
}

install_nginx() {
  if command -v nginx >/dev/null 2>&1; then
    log "nginx already installed"
    return
  fi
  log "installing nginx (${PKG_MGR:-unknown package manager})"
  [[ "$PKG_MGR" == apt-get ]] && run env DEBIAN_FRONTEND=noninteractive apt-get update -y
  pkg_install nginx || die "could not install nginx automatically; install it and re-run with --reverse-proxy"
}

nginx_conf_path() {
  if [[ -d /etc/nginx/conf.d ]]; then
    echo /etc/nginx/conf.d/socks5-rs.conf
  elif [[ -d /etc/nginx/http.d ]]; then
    echo /etc/nginx/http.d/socks5-rs.conf
  else
    run install -d -m 0755 /etc/nginx/conf.d
    echo /etc/nginx/conf.d/socks5-rs.conf
  fi
}

nginx_reload() {
  run systemctl enable nginx >/dev/null 2>&1 || true
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q '^nginx'; then
    run systemctl restart nginx
  elif command -v rc-service >/dev/null 2>&1; then
    run rc-update add nginx default 2>/dev/null || true
    run rc-service nginx restart
  else
    run nginx -s reload 2>/dev/null || run nginx
  fi
}

setup_tls_certbot() {
  [[ -n "$PROXY_DOMAIN" ]] || {
    warn "no --proxy-domain given: dashboard served over plain HTTP (credentials unencrypted). Provide a domain for HTTPS."
    return
  }
  if ! command -v certbot >/dev/null 2>&1; then
    log "installing certbot for Let's Encrypt TLS"
    case "$PKG_MGR" in
      apt-get) pkg_install certbot python3-certbot-nginx || true ;;
      dnf|yum) pkg_install certbot python3-certbot-nginx || true ;;
      apk)     pkg_install certbot certbot-nginx || true ;;
      *)       warn "certbot unavailable for ${PKG_MGR}; run manually: certbot --nginx -d ${PROXY_DOMAIN}"; return ;;
    esac
  fi
  command -v certbot >/dev/null 2>&1 || { warn "certbot not installed; skipping TLS"; return; }
  local email_args
  if [[ -n "$PROXY_EMAIL" ]]; then
    email_args=(-m "$PROXY_EMAIL")
  else
    email_args=(--register-unsafely-without-email)
  fi
  log "requesting Let's Encrypt certificate for ${PROXY_DOMAIN} (ports 80/443 must be reachable and DNS must resolve here)"
  if run certbot --nginx -d "$PROXY_DOMAIN" --non-interactive --agree-tos --redirect "${email_args[@]}"; then
    PROXY_TLS=1
    firewall_allow 443 tcp 'socks5-rs HTTPS'
    log "TLS enabled for https://${PROXY_DOMAIN}/"
    sync_socks_tls_from_letsencrypt
  else
    warn "certbot failed — dashboard remains on HTTP. Verify DNS points here and 80/443 are open, then re-run: certbot --nginx -d ${PROXY_DOMAIN}"
  fi
}

setup_reverse_proxy() {
  [[ "$REVERSE_PROXY" -eq 1 ]] || return
  if [[ "$PLATFORM" != linux ]]; then
    warn "reverse-proxy auto-setup is Linux-only; configure a proxy to 127.0.0.1:8080 manually"
    return
  fi
  detect_pkg_mgr
  install_nginx

  local conf server_name
  conf="$(nginx_conf_path)"
  server_name="${PROXY_DOMAIN:-_}"
  log "writing nginx reverse proxy config ${conf} (-> 127.0.0.1:8080)"
  run tee "$conf" >/dev/null <<EOF
# socks5-rs dashboard/API reverse proxy — generated by install.sh.
# Backend (API) listens on 127.0.0.1:8080; metrics stay local on 127.0.0.1:9090.
server {
    listen ${PROXY_HTTP_PORT};
    listen [::]:${PROXY_HTTP_PORT};
    server_name ${server_name};

    client_max_body_size 4m;

    location / {
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
        proxy_pass http://127.0.0.1:8080;
    }
}
EOF

  # Debian/Ubuntu ship a default site on :80 that would collide with ours.
  if [[ "$PROXY_HTTP_PORT" == 80 && -e /etc/nginx/sites-enabled/default ]]; then
    log "removing default nginx site to free port 80"
    run rm -f /etc/nginx/sites-enabled/default
  fi

  run nginx -t
  nginx_reload
  firewall_allow "${PROXY_HTTP_PORT}" tcp 'socks5-rs dashboard (HTTP)'
  setup_tls_certbot
}

create_proxy_user() {
  [[ -n "$PROXY_USER" ]] || return
  log "creating SOCKS5 user '${PROXY_USER}'"
  run "$BIN_PATH" --config "$CONFIG_FILE" users add "$PROXY_USER" "$PROXY_PASSWORD"
}

wait_for_health() {
  [[ "$SKIP_SERVICE" -eq 1 ]] && return
  log "waiting for health check"
  local i
  for i in $(seq 1 30); do
    if "$BIN_PATH" --config "$CONFIG_FILE" healthcheck >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  warn "health check did not pass within 30s — check logs"
  return 0
}

# Public URL for the dashboard/API, accounting for the reverse proxy + TLS.
dashboard_url() {
  if [[ "$REVERSE_PROXY" -eq 1 && "$PLATFORM" == linux ]]; then
    if [[ "$PROXY_TLS" -eq 1 && -n "$PROXY_DOMAIN" ]]; then
      echo "https://${PROXY_DOMAIN}/"
    elif [[ -n "$PROXY_DOMAIN" ]]; then
      [[ "$PROXY_HTTP_PORT" == 80 ]] && echo "http://${PROXY_DOMAIN}/" || echo "http://${PROXY_DOMAIN}:${PROXY_HTTP_PORT}/"
    else
      local host; host="$(hostname -I 2>/dev/null | awk '{print $1}')"; host="${host:-<server-ip>}"
      [[ "$PROXY_HTTP_PORT" == 80 ]] && echo "http://${host}/" || echo "http://${host}:${PROXY_HTTP_PORT}/"
    fi
  else
    echo "http://127.0.0.1:8080/  (localhost only — use an SSH tunnel or --reverse-proxy)"
  fi
}

write_credentials() {
  CREDS_FILE="${DATA_DIR}/install-credentials.txt"
  run tee "$CREDS_FILE" >/dev/null <<EOF
socks5-rs install credentials ($(date -u +%Y-%m-%dT%H:%M:%SZ))
============================================================
Release:     ${VERSION}
Binary:      ${BIN_PATH}
Config:      ${CONFIG_FILE}
Env/secrets: ${ENV_FILE}

Dashboard/API:
  URL:      $(dashboard_url)
  Username: admin
  Password: ${ADMIN_PASSWORD}

Metrics/health:
  http://127.0.0.1:9090/livez
  http://127.0.0.1:9090/metrics

  SOCKS5 proxy:
  Listen:   0.0.0.0:${SOCKS_PORT}
  TLS:      $( [[ "$SOCKS_TLS" -eq 1 ]] && echo "enabled (${SOCKS_TLS_MODE}); cert ${SOCKS_TLS_CERT_DST}" || echo "disabled (plain SOCKS5)" )
  UDP relay: ${UDP_PORT_MIN}-${UDP_PORT_MAX}/udp (VoIP)
  UDP advertised IP: ${UDP_ADVERTISED_IP:-<relay bind IP>}
EOF
  if [[ -n "$PROXY_USER" ]]; then
    run tee -a "$CREDS_FILE" >/dev/null <<EOF
  User:     ${PROXY_USER}
  Password: ${PROXY_PASSWORD}
EOF
  fi
  run chown socks5:socks5 "$CREDS_FILE"
  run chmod 0600 "$CREDS_FILE"
}

print_summary() {
  cat <<EOF

╔══════════════════════════════════════════════════════════════╗
║  socks5-rs installed successfully (${VERSION})                  ║
╚══════════════════════════════════════════════════════════════╝

  SOCKS5:   $( [[ "$SOCKS_TLS" -eq 1 ]] && echo "socks5 over TLS on :${SOCKS_PORT} (${SOCKS_TLS_MODE} cert)" || echo "socks5://127.0.0.1:${SOCKS_PORT}" )
  UDP:      ${UDP_PORT_MIN}-${UDP_PORT_MAX}/udp (VoIP relay range, opened in firewall)
  Dashboard/API: $(dashboard_url)
  Metrics:  http://127.0.0.1:9090/livez  (localhost only)

  Admin login:
    username: admin
    password: ${ADMIN_PASSWORD}
EOF
  if [[ "$REVERSE_PROXY" -eq 1 && "$PLATFORM" == linux ]]; then
    if [[ "$PROXY_TLS" -eq 1 ]]; then
      cat <<EOF

  Reverse proxy: nginx (HTTPS via Let's Encrypt) -> 127.0.0.1:8080
EOF
    else
      cat <<EOF

  Reverse proxy: nginx (HTTP) -> 127.0.0.1:8080
  WARNING: no TLS — admin credentials travel in plaintext. Re-run with
           --proxy-domain <DOMAIN> --proxy-email <EMAIL> for HTTPS.
EOF
    fi
  elif [[ "$DASHBOARD_INSTALLED" -eq 1 ]]; then
    cat <<'EOF'

  Dashboard bundled but bound to localhost. Expose it with either:
    - SSH tunnel:  ssh -L 8080:127.0.0.1:8080 user@server   then open http://127.0.0.1:8080/
    - Reverse proxy: re-run install.sh --reverse-proxy  (or --proxy-domain DOMAIN for HTTPS)
EOF
  fi
  if [[ -z "$UDP_ADVERTISED_IP" ]]; then
    cat <<'EOF'

  Note: for UDP/VoIP (e.g. WhatsApp calls) behind NAT, re-run with
        --udp-advertised-ip <YOUR_PUBLIC_IP> so clients reach the relay.
EOF
  fi
  if [[ "$SOCKS_TLS" -eq 1 ]]; then
    cat <<EOF

  SOCKS-over-TLS: enabled (${SOCKS_TLS_MODE})
    cert: ${SOCKS_TLS_CERT_DST}
    key:  ${SOCKS_TLS_KEY_DST}
EOF
    if [[ "$SOCKS_TLS_MODE" == "self-signed" ]]; then
      cat <<EOF
    Clients must use a SOCKS5-over-TLS capable client and trust this cert
    (copy ${SOCKS_TLS_CERT_DST}, or use --proxy-domain for a Let's Encrypt cert).
EOF
    fi
  fi
  if [[ -n "$PROXY_USER" ]]; then
    cat <<EOF

  SOCKS5 user:
    username: ${PROXY_USER}
    password: ${PROXY_PASSWORD}
EOF
  fi
  cat <<EOF

  Credentials saved: ${CREDS_FILE}
  Config:            ${CONFIG_FILE}

  Commands:
EOF
  if [[ "$PLATFORM" == linux ]]; then
    cat <<EOF
    systemctl status socks5-rs
    systemctl reload socks5-rs
    journalctl -u socks5-rs -f
EOF
  else
    cat <<EOF
    launchctl print system/com.socks5-rs.server
    tail -f ${LOG_DIR}/stderr.log
EOF
  fi
  echo
  warn "Store credentials securely and delete ${CREDS_FILE} when done."
}

main() {
  require_root
  detect_platform
  resolve_version
  download_release
  generate_secrets
  install_binary

  case "$PLATFORM" in
    linux)  setup_user_linux ;;
    macos)  setup_user_macos ;;
    windows) die "Windows: extract ${RELEASE_BIN} manually and run as a service" ;;
  esac

  install_dashboard
  provision_socks_tls_cert
  write_config
  write_env_file

  case "$PLATFORM" in
    linux)
      install_systemd
      setup_firewall_linux
      setup_reverse_proxy
      ;;
    macos)
      install_launchd
      warn "macOS: configure pf manually if you need host firewall rules"
      [[ "$REVERSE_PROXY" -eq 1 ]] && warn "macOS: reverse-proxy auto-setup is Linux-only; skipped"
      ;;
  esac

  wait_for_health
  create_proxy_user
  write_credentials
  print_summary
}

main "$@"
