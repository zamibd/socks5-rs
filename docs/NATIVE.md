# Native install (A→Z)

This guide covers installing **socks5-rs directly on the host** — no Docker —
using `install.sh` from GitHub Releases. It includes dashboard hosting, reverse
proxy + HTTPS, UDP/VoIP (WhatsApp calls), verification, day-2 operations, and
troubleshooting.

For container deployments see [INSTALL.md](INSTALL.md) (Docker section). For
configuration field reference see [CONFIG.md](CONFIG.md).

---

## What you get

| Component | Default | Notes |
|---|---|---|
| SOCKS5 proxy | `0.0.0.0:1080` | Public; userpass auth enabled |
| Admin dashboard | `http://127.0.0.1:8080/` | Bundled SPA from release archive |
| Metrics / health | `http://127.0.0.1:9090/` | `/livez`, `/metrics` — localhost only |
| Database | SQLite at `/var/lib/socks5/socks5.db` | No Postgres required |
| Service | `systemd` (Linux) or `launchd` (macOS) | Hardened unit |
| Firewall | ufw / firewalld / iptables | SOCKS TCP + UDP relay range |
| Reverse proxy | Optional (nginx) | `--reverse-proxy` or `--proxy-domain` |

---

## Requirements

- **Linux** (primary): x86_64 or aarch64. **macOS** supported for dev (no reverse-proxy auto-setup).
- **Root** for `install.sh` (creates user, systemd unit, firewall rules).
- **Outbound HTTPS** to GitHub Releases (binary download).
- For **HTTPS dashboard**: a DNS A/AAAA record pointing at this server and ports **80 + 443** reachable from the internet (Let's Encrypt HTTP-01).

---

## One-command install

### Minimal (latest release)

```bash
curl -fsSL https://raw.githubusercontent.com/zamibd/socks5-rs/main/install.sh | sudo bash
```

Credentials are written to `/var/lib/socks5/install-credentials.txt` (mode `0600`).

### Recommended production (HTTPS dashboard + SOCKS5 user + VoIP)

Replace the domain, email, and public IP with your values:

```bash
curl -fsSL https://raw.githubusercontent.com/zamibd/socks5-rs/main/install.sh \
  | sudo bash -s -- \
      --version 1.0.4 \
      --proxy-domain proxy.example.com \
      --proxy-email admin@example.com \
      --proxy-user alice \
      --udp-advertised-ip 203.0.113.10
```

### From a local clone

```bash
make setup
make setup VERSION=1.0.4 PROXY_USER=alice ADMIN_PASS='secret'
```

### Installer flags

Pass flags after `bash -s --` when piping from curl.

| Flag | Env var | Purpose |
|---|---|---|
| `--version TAG` | `SOCKS5_VERSION` | Release tag (default: latest) |
| `--admin-password PASS` | `SOCKS5_ADMIN_PASSWORD` | Dashboard admin password (default: random) |
| `--proxy-user NAME` | `SOCKS5_PROXY_USER` | Create a SOCKS5 user in SQLite |
| `--proxy-password PASS` | `SOCKS5_PROXY_PASSWORD` | Password for `--proxy-user` (default: random) |
| `--socks-port PORT` | `SOCKS5_PORT` | SOCKS5 listen port (default: `1080`) |
| `--reverse-proxy` | `SOCKS5_REVERSE_PROXY=1` | Install nginx → `127.0.0.1:8080` |
| `--proxy-domain DOMAIN` | `SOCKS5_PROXY_DOMAIN` | Public hostname + HTTPS (certbot) |
| `--proxy-email EMAIL` | `SOCKS5_PROXY_EMAIL` | Let's Encrypt registration email |
| `--proxy-http-port PORT` | `SOCKS5_PROXY_HTTP_PORT` | nginx HTTP port (default: `80`) |
| `--socks-tls` | `SOCKS5_SOCKS_TLS=1` | SOCKS-over-TLS; auto cert (LE with domain, else self-signed) |
| `--socks-tls-cert FILE` / `--socks-tls-key FILE` | `SOCKS5_SOCKS_TLS_CERT` / `_KEY` | Bring-your-own cert/key (PEM) |
| `--socks-tls-client-ca FILE` | `SOCKS5_SOCKS_TLS_CLIENT_CA` | Require + verify client certs (mTLS) |
| `--udp-advertised-ip IP` | `SOCKS5_UDP_ADVERTISED_IP` | Public IP for UDP ASSOCIATE replies |
| `--udp-port-min N` | `SOCKS5_UDP_RELAY_PORT_MIN` | UDP relay range start (default: `41000`) |
| `--udp-port-max N` | `SOCKS5_UDP_RELAY_PORT_MAX` | UDP relay range end (default: `41010`) |
| `--skip-firewall` | — | Do not modify firewall |
| `--skip-service` | — | Install files only; do not start service |
| `--dry-run` | — | Print actions without applying |

---

## What `install.sh` does (step by step)

1. Detects OS/arch and downloads the matching release archive from GitHub.
2. Installs `/usr/local/bin/socks5-rs`.
3. Deploys the admin dashboard to `/usr/share/socks5/dashboard` (when bundled in the archive).
4. Creates the `socks5` system user and data/log directories.
5. Writes `/etc/socks5/config.yaml` and `/etc/socks5/socks5.env` (JWT secret, admin hash).
6. Installs and enables `systemd` (Linux) or `launchd` (macOS).
7. Opens firewall: SOCKS5 TCP port + UDP relay range `41000–41010/udp`.
8. Optionally installs **nginx** reverse proxy and **certbot** TLS.
9. Waits for health check, creates optional SOCKS5 user, saves credentials file.

### Paths after install

| Path | Purpose |
|---|---|
| `/usr/local/bin/socks5-rs` | Binary |
| `/etc/socks5/config.yaml` | Main config (mode `0640`) |
| `/etc/socks5/socks5.env` | Secrets — JWT, admin hash (mode `0600`) |
| `/var/lib/socks5/` | SQLite DB, credentials file |
| `/var/log/socks5/` | JSON logs (when `logging.directory` set) |
| `/usr/share/socks5/dashboard/` | Admin SPA static files |
| `/etc/nginx/conf.d/socks5-rs.conf` | Reverse proxy (when enabled) |
| `/run/socks5/socks5.pid` | PID file for reload/stop |

---

## Verify the install

```bash
# Service
sudo systemctl status socks5-rs

# Config
sudo socks5-rs --config /etc/socks5/config.yaml validate-config

# Health (metrics listener)
curl -fsS http://127.0.0.1:9090/livez

# Dashboard (localhost)
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/

# SOCKS5 TCP through the proxy (replace user/pass)
curl -sS --socks5-hostname alice:PASSWORD@127.0.0.1:1080 https://api.ipify.org

# UDP ASSOCIATE (from repo checkout)
python3 scripts/udp_test.py
```

---

## Reverse proxy and HTTPS

By default the API and dashboard bind to **127.0.0.1:8080** only. To reach the
admin UI from another machine without an SSH tunnel, use the installer’s nginx
setup.

### HTTP only (no TLS)

```bash
sudo ./install.sh --reverse-proxy
# Dashboard: http://<server-ip>/
```

Admin credentials travel in **plaintext** without TLS. Use only on trusted networks or add `--proxy-domain` for HTTPS.

### HTTPS with Let's Encrypt

Prerequisites:

- DNS `A` (or `AAAA`) for your domain points to this server.
- Ports **80** and **443** open in cloud/host firewall.
- No other service bound to port 80 (installer removes Debian `default` nginx site).

```bash
sudo ./install.sh \
  --proxy-domain proxy.example.com \
  --proxy-email admin@example.com
```

nginx proxies `https://proxy.example.com/` → `http://127.0.0.1:8080/`. Metrics stay on `127.0.0.1:9090`.

### SOCKS-over-TLS (encrypt the proxy traffic itself)

`--proxy-domain` only secures the **dashboard**. To encrypt the **SOCKS5 protocol**
on the listen port, add `--socks-tls`. This sets `tls.enabled: true` in
`config.yaml` and provisions the certificate automatically — no manual steps:

```bash
# Self-signed cert (works anywhere, no DNS needed). Clients must trust the cert.
sudo ./install.sh --socks-tls

# Reuse the Let's Encrypt cert (publicly trusted). Also installs a certbot deploy
# hook that syncs renewals and reloads the service.
sudo ./install.sh --proxy-domain proxy.example.com \
                  --proxy-email admin@example.com \
                  --socks-tls

# Bring your own cert/key.
sudo ./install.sh --socks-tls-cert /path/fullchain.pem --socks-tls-key /path/privkey.pem

# Mutual TLS: also require and verify client certificates.
sudo ./install.sh --socks-tls --socks-tls-client-ca /path/ca.pem
```

Certificates are stored at `/etc/socks5/socks-tls.crt` and `.key`
(mode `0640`, `root:socks5`). The client must be a **SOCKS5-over-TLS** capable
client on the same port (default `1080`). Plain SOCKS5 clients will fail to
connect once TLS is enabled.

### SSH tunnel (no reverse proxy)

```bash
ssh -L 8080:127.0.0.1:8080 user@your-server
# Open http://127.0.0.1:8080/ locally
```

### Manual nginx snippet

If you prefer your own proxy config:

```nginx
server {
    listen 443 ssl;
    server_name proxy.example.com;
    # ssl_certificate ... (your cert)

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## UDP / VoIP (WhatsApp calls)

TCP browsing works without extra config. **Call media uses UDP ASSOCIATE.** On a
server behind NAT or with a non-obvious public IP you must advertise a reachable
address and open the relay port range.

1. Set **`udp.advertised_ip`** to this machine’s **public** IP.
2. Open **`41000–41010/udp`** (or your configured range) in the host/cloud firewall.
3. Ensure the **client app routes UDP through SOCKS5** (not all clients do).

Installer:

```bash
sudo ./install.sh --udp-advertised-ip 203.0.113.10
```

Config (`/etc/socks5/config.yaml`):

```yaml
udp:
  enabled: true
  advertised_ip: "203.0.113.10"
  relay_port_min: 41000
  relay_port_max: 41010
```

Or env in `/etc/socks5/socks5.env`:

```bash
SOCKS5_UDP_ADVERTISED_IP=203.0.113.10
SOCKS5_UDP_RELAY_PORT_MIN=41000
SOCKS5_UDP_RELAY_PORT_MAX=41010
```

Then reload:

```bash
sudo systemctl reload socks5-rs
```

See [SOCKS5_UDP.md](SOCKS5_UDP.md) for protocol details.

**Symptom:** WhatsApp (or other VoIP) shows “connecting…” forever while normal
web browsing through the proxy works → almost always missing `advertised_ip` or
closed UDP relay ports.

---

## SOCKS5 users

Create additional users after install:

```bash
sudo socks5-rs --config /etc/socks5/config.yaml users add bob 'SecretPass123'
sudo socks5-rs --config /etc/socks5/config.yaml users list
sudo socks5-rs --config /etc/socks5/config.yaml users passwd bob 'NewPass'
```

Hash a password for static config:

```bash
socks5-rs hash-password 'my-password'
```

---

## Day-2 operations

### Logs

```bash
sudo journalctl -u socks5-rs -f
# or file logs when configured:
sudo tail -f /var/log/socks5/socks5*.log
```

### Reload config (hot reload)

```bash
sudo systemctl reload socks5-rs    # SIGHUP — swaps config atomically
# or
sudo socks5-rs --config /etc/socks5/config.yaml reload --pid-file /run/socks5/socks5.pid
```

### Stop / start

```bash
sudo systemctl stop socks5-rs
sudo systemctl start socks5-rs
```

### Upgrade to a new release

```bash
sudo ./install.sh --version 1.0.5
# Re-applies binary, dashboard, config template fields; preserves env secrets if paths unchanged.
```

Or download a release archive manually, replace `/usr/local/bin/socks5-rs` and
`/usr/share/socks5/dashboard`, then `sudo systemctl restart socks5-rs`.

### Metrics

```bash
curl -fsS http://127.0.0.1:9090/metrics | head
curl -fsS http://127.0.0.1:9090/livez
```

Expose Prometheus only via SSH tunnel or a separate locked-down proxy — do not
publish `:9090` publicly without authentication.

---

## Troubleshooting

### Service fails to start

```bash
sudo journalctl -u socks5-rs -n 50 --no-pager
sudo socks5-rs --config /etc/socks5/config.yaml validate-config
```

Common causes:

| Error / symptom | Fix |
|---|---|
| `jwt_secret` placeholder / production validation | Set `SOCKS5_JWT_SECRET` in `/etc/socks5/socks5.env` (`openssl rand -hex 32`) |
| `admin_password_hash` missing | Run `socks5-rs hash-password` and set `SOCKS5_ADMIN_PASSWORD_HASH` in env file |
| Permission denied on `/var/lib/socks5` | `sudo chown -R socks5:socks5 /var/lib/socks5` |
| Address already in use `:1080` | Change `server.listen` or stop conflicting process |

### Dashboard returns 404 or blank page

- Confirm dashboard was installed: `ls /usr/share/socks5/dashboard/index.html`
- Confirm config: `grep dashboard_dir /etc/socks5/config.yaml` → should be `/usr/share/socks5/dashboard`
- Re-run install from release **≥ 1.0.4** (dashboard bundled) or build locally: `make dashboard` and set `api.dashboard_dir`.
- Behind nginx: `sudo nginx -t && curl -v http://127.0.0.1:8080/`

### Cannot log in to dashboard

- Use user **`admin`** and the password from `/var/lib/socks5/install-credentials.txt`.
- Reset hash: `HASH=$(socks5-rs hash-password 'newpass')` → update `SOCKS5_ADMIN_PASSWORD_HASH` in env → `sudo systemctl restart socks5-rs`.

### SOCKS5 auth fails

- Default install disables no-auth (`allow_no_auth: false`). Create a user or use `--proxy-user` at install time.
- Check brute-force ban: wait or inspect logs for `auth failure` / ban messages.

### TCP works but VoIP / WhatsApp calls hang on “connecting…”

1. Set `udp.advertised_ip` to the server’s **public** IP (not `172.x` / `10.x`).
2. Open **UDP `41000–41010`** (or your range) in cloud security group + host firewall.
3. Reload service after config change.
4. Test: `python3 scripts/udp_test.py` (from repo; expects user `testuser` or adjust script).
5. Confirm the **client** supports UDP over SOCKS5.

### certbot / HTTPS failed

- DNS must resolve to this host: `dig +short proxy.example.com`
- Port 80 must be free and reachable: `curl -I http://proxy.example.com/`
- Retry: `sudo certbot --nginx -d proxy.example.com`
- Check nginx error log: `sudo tail /var/log/nginx/error.log`

### nginx fails to start (port 80 in use)

```bash
sudo ss -tlnp | grep ':80'
sudo rm -f /etc/nginx/sites-enabled/default   # Debian/Ubuntu default site
sudo nginx -t && sudo systemctl restart nginx
```

### High connection count / performance

- `server.workers: 0` uses one accept loop per CPU with `SO_REUSEPORT`.
- Raise `LimitNOFILE` in the systemd unit (default `1048576`).
- See [PERFORMANCE.md](PERFORMANCE.md).

### Firewall rules missing after reboot (iptables only)

`install.sh` adds ephemeral iptables rules when ufw/firewalld are absent. Install
`iptables-persistent` or use ufw:

```bash
sudo ufw allow 1080/tcp
sudo ufw allow 41000:41010/udp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

---

## Uninstall

```bash
make uninstall
# or manually:
sudo systemctl disable --now socks5-rs
sudo rm -f /etc/systemd/system/socks5-rs.service /usr/local/bin/socks5-rs
sudo systemctl daemon-reload
# Optional: remove data
# sudo rm -rf /etc/socks5 /var/lib/socks5 /var/log/socks5 /usr/share/socks5
```

---

## Manual install (without `install.sh`)

When you build from source or need full control:

```bash
cargo build --release --locked
sudo install -m 0755 target/release/socks5-rs /usr/local/bin/
sudo cp config.example.yaml /etc/socks5/config.yaml
# Edit config; set api.dashboard_dir if you built dashboard:
cd dashboard && npm ci && npm run build
sudo cp -r dist /usr/share/socks5/dashboard

sudo groupadd --system socks5 2>/dev/null || true
sudo useradd --system --gid socks5 --no-create-home socks5 2>/dev/null || true
sudo mkdir -p /var/lib/socks5 && sudo chown socks5:socks5 /var/lib/socks5

# Secrets
echo "SOCKS5_JWT_SECRET=$(openssl rand -hex 32)" | sudo tee /etc/socks5/socks5.env
echo "SOCKS5_ADMIN_PASSWORD_HASH=$(socks5-rs hash-password 'admin')" | sudo tee -a /etc/socks5/socks5.env
sudo chmod 600 /etc/socks5/socks5.env

# Use deploy/socks5-rs.service or re-run install.sh --skip-service for unit only
sudo socks5-rs --config /etc/socks5/config.yaml start --pid-file /run/socks5/socks5.pid
```

---

## Related docs

- [INSTALL.md](INSTALL.md) — Docker and generic install notes
- [CONFIG.md](CONFIG.md) — full configuration reference
- [SOCKS5_UDP.md](SOCKS5_UDP.md) — UDP relay and VoIP behind NAT
- [SECURITY.md](SECURITY.md) — ACLs, rate limits, TLS
- [API.md](API.md) — REST API and dashboard auth
