# Installation

For **native (non-Docker) A→Z setup**, reverse proxy, VoIP, and troubleshooting,
see **[NATIVE.md](NATIVE.md)**.

## Requirements

- **Rust** 1.75 or newer (`rustup` recommended). Built and tested on stable.
- A C toolchain and `pkg-config` (for transitive native dependencies).
- Linux is the primary target; macOS is supported for development.

## Build from source

```bash
git clone https://github.com/example/socks5-rs
cd socks5-rs
cargo build --release
# Binary: target/release/socks5-rs
```

### Feature flags

The default build enables all backends and the API. You can trim it:

```bash
# SQLite only, no TLS, no REST API:
cargo build --release --no-default-features --features sqlite

# PostgreSQL + TLS + API:
cargo build --release --no-default-features --features "postgres tls api"
```

| Feature | Enables |
|---|---|
| `sqlite` | SQLite database backend |
| `postgres` | PostgreSQL database backend |
| `mysql` | MySQL/MariaDB backend |
| `tls` | SOCKS-over-TLS and mTLS (rustls) |
| `api` | REST management API + dashboard host |

## Install the binary

```bash
sudo install -m 0755 target/release/socks5-rs /usr/local/bin/socks5-rs
sudo mkdir -p /etc/socks5 /var/lib/socks5
sudo cp config.example.yaml /etc/socks5/config.yaml
```

Create a service user and directories (matching the systemd unit):

```bash
sudo groupadd --system socks5
sudo useradd --system --gid socks5 --no-create-home --shell /usr/sbin/nologin socks5
sudo chown -R socks5:socks5 /var/lib/socks5
```

## systemd

```bash
sudo cp deploy/socks5-rs.service /etc/systemd/system/
sudo cp deploy/socks5.env.example /etc/socks5/socks5.env
sudo chmod 600 /etc/socks5/socks5.env
# Set SOCKS5_JWT_SECRET and SOCKS5_ADMIN_PASSWORD_HASH in the env file.
sudo systemctl daemon-reload
sudo systemctl enable --now socks5-rs
sudo systemctl status socks5-rs
```

Reload configuration without dropping connections:

```bash
sudo systemctl reload socks5-rs   # sends SIGHUP
```

## Docker

```bash
docker build -t socks5-rs:latest .
docker run -d --name socks5-rs \
  -p 1080:1080 -p 8080:8080 -p 9090:9090 \
  -e SOCKS5_SERVER_LISTEN=0.0.0.0:1080 \
  -e SOCKS5_API_LISTEN=0.0.0.0:8080 \
  -e SOCKS5_METRICS_LISTEN=0.0.0.0:9090 \
  -e SOCKS5_JWT_SECRET="$(openssl rand -hex 32)" \
  -v socks5-data:/var/lib/socks5 \
  socks5-rs:latest
```

Or the full stack (proxy + PostgreSQL + nginx). All values come from a `.env`
file. **nginx** (`nginx:alpine`) reverse-proxies the API, dashboard, and
metrics; those endpoints are bound to **127.0.0.1 only** on the host. SOCKS5
remains publicly reachable on `${SOCKS5_PORT}` (default 1080).

```bash
cp .env.example .env
# Edit .env: set SOCKS5_JWT_SECRET and SOCKS5_ADMIN_PASSWORD_HASH
#   openssl rand -hex 32
#   socks5-rs hash-password 'admin-pass'

docker compose up -d
# with Prometheus (also localhost-only on the host):
docker compose --profile monitoring up -d
```

Access locally:

```bash
curl -fsS http://127.0.0.1:8080/api/server/info   # via nginx
curl -fsS http://127.0.0.1:9090/livez             # via nginx
```

## Verify

```bash
socks5-rs version
socks5-rs --config /etc/socks5/config.yaml validate-config
curl -fsS http://127.0.0.1:9090/livez   # -> OK
```
