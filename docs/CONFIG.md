# Configuration

socks5-rs loads a single configuration file in **YAML**, **TOML**, or **JSON**,
selected by file extension (`.yaml`/`.yml`, `.toml`, `.json`). All fields are
optional and fall back to secure defaults. A full annotated example lives in
[`config.example.yaml`](../config.example.yaml).

The configuration is validated at load and on every hot-reload; invalid configs
are rejected and the previous good config is retained.

## Loading & precedence

```
defaults  <  config file  <  environment variables (SOCKS5_*)
```

### Environment overrides

A subset of security-sensitive fields can be overridden by environment variables
so secrets never need to live in files:

| Variable | Overrides |
|---|---|
| `SOCKS5_SERVER_LISTEN` | `server.listen` |
| `SOCKS5_LOG_LEVEL` | `logging.level` |
| `SOCKS5_JWT_SECRET` | `api.jwt_secret` |
| `SOCKS5_DATABASE_URL` | `database.url` |
| `SOCKS5_API_LISTEN` | `api.listen` |
| `SOCKS5_METRICS_LISTEN` | `metrics.listen` |
| `SOCKS5_ADMIN_PASSWORD_HASH` | `api.admin_password_hash` |
| `SOCKS5_CONFIG` | config file path (CLI `--config`) |

`RUST_LOG` (a `tracing`/`env_filter` directive) takes precedence over
`logging.level` when set.

## Hot reload

The server watches the config file and reloads automatically on change; you can
also trigger a reload explicitly:

```bash
socks5-rs --config /etc/socks5/config.yaml reload   # SIGHUP to the running PID
# or via the API:
curl -X POST -H "authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/reload
```

Reloaded values apply to **new** connections. Fields consumed once at startup
(worker count, listen socket, TLS material) require a restart.

## Sections

### `server`
| Field | Default | Description |
|---|---|---|
| `listen` | `0.0.0.0:1080` | SOCKS5 bind address |
| `workers` | `0` | Accept-loop workers (`0` = one per CPU) |
| `reuse_port` | `true` | `SO_REUSEPORT` kernel load balancing |
| `tcp_keepalive` | `true` | Enable TCP keepalive |
| `tcp_keepalive_time` | `60s` | Idle before keepalive probes |
| `tcp_nodelay` | `true` | Disable Nagle for low latency |
| `handshake_timeout` | `10s` | Bound on negotiation + request |
| `connect_timeout` | `10s` | Upstream connect deadline |
| `idle_timeout` | `300s` | Relay torn down after this idle period |
| `max_connections` | `1000000` | Global concurrency cap (`0` = unlimited) |
| `buffer_size` | `32768` | Relay copy buffer bytes |
| `buffer_pool_size` | `1024` | Preallocated pooled buffers |

### `auth`
| Field | Default | Description |
|---|---|---|
| `allow_no_auth` | `false` | Permit method `0x00` (off by default) |
| `enable_userpass` | `true` | RFC 1929 username/password |
| `enable_gssapi` | `false` | GSSAPI method negotiation |
| `static_users` | `[]` | Inline users: `{username, password_hash}` (Argon2) |

Preference order when multiple are enabled: **userpass → gssapi → none**.

### `dns`
| Field | Default | Description |
|---|---|---|
| `local_resolution` | `true` | Resolve at the proxy |
| `servers` | `[]` | Upstream resolvers (`[]` = system) |
| `cache` | `true` | In-process DNS cache |
| `cache_size` | `10000` | Max cache entries |
| `timeout` | `5s` | Query timeout |
| `happy_eyeballs` | `true` | RFC 8305 IPv4/IPv6 racing |
| `happy_eyeballs_delay` | `250ms` | Stagger between attempts |

### `acl`
| Field | Description |
|---|---|
| `allow_cidrs` | Source whitelist (empty = allow all) |
| `deny_cidrs` | Source blacklist (wins over allow) |
| `deny_dst_cidrs` | Forbidden destination networks |
| `deny_dst_ports` | Forbidden destination ports |
| `geoip_db` | Path to a GeoLite2-Country `.mmdb` |
| `allow_countries` / `deny_countries` | ISO country filters on the source |

CIDRs accept bare IPs (treated as `/32` or `/128`).

### `rate_limit`
Token-bucket per source IP: `enabled`, `per_ip_per_second`, `burst`.

### `brute_force`
`enabled`, `max_failures`, `window`, `ban_duration`, and optional `ban_log`
(appends `TIMESTAMP BAN <ip>` lines for fail2ban).

### `tls`
`enabled`, `cert`, `key`, `require_client_cert` (mTLS), `client_ca`.

### `logging`
`level`, `format` (`json`/`pretty`/`compact`), optional `directory` +
`file_prefix` for daily rolling files.

### `api`
`enabled`, `listen`, `jwt_secret` (≥16 chars), `jwt_ttl`, `api_keys`,
`dashboard_dir`, `admin_username`, `admin_password_hash`.

### `metrics`
`enabled`, `listen` (serves `/metrics`, `/healthz`, `/readyz`, `/livez`).

### `database`
`enabled`, `driver` (`sqlite`/`postgres`/`mysql`), `url`, `max_connections`,
`min_connections`, `acquire_timeout`, `auto_migrate`. The placeholder dialect is
inferred from the URL scheme, so a `postgres://` URL always works.

### `udp`
`enabled`, `max_packet_size`, `session_timeout`, `full_cone`.

## Durations

Duration fields accept human-readable values: `250ms`, `10s`, `5m`, `1h`.
