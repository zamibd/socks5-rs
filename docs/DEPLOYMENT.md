# Deployment

## Topology

socks5-rs exposes three logical endpoints:

| Port (default) | Purpose | Docker Compose exposure |
|---|---|---|
| `1080` | SOCKS5 proxy | Public (`0.0.0.0`) |
| `8080` | REST API + dashboard | **localhost only** via nginx |
| `9090` | Prometheus metrics + health probes | **localhost only** via nginx |

In Docker Compose, **nginx** (`nginx:alpine`) reverse-proxies `8080` and
`9090` to the socks5 container on the internal network. Host bindings use
`127.0.0.1` so management and monitoring endpoints are not reachable from
other machines. SOCKS5 clients connect directly to the published proxy port.

On bare metal, bind `8080`/`9090` to localhost or a private interface and front
them with an authenticating reverse proxy if remote access is required.

## systemd (bare metal / VM)

See [INSTALL.md](INSTALL.md#systemd). Key operations:

```bash
sudo systemctl enable --now socks5-rs   # start at boot
sudo systemctl reload socks5-rs         # SIGHUP -> hot reload
sudo systemctl stop socks5-rs           # SIGTERM -> graceful drain
journalctl -u socks5-rs -f              # follow logs
```

The unit uses `TimeoutStopSec=40` so in-flight sessions drain (the server waits
up to 30s for sessions before exiting).

## Docker / Compose

Configuration and secrets are supplied through a `.env` file (loaded
automatically by Compose); `docker-compose.yml` contains no hard-coded values.

The stack runs **nginx** (`nginx:alpine`) as a reverse proxy. API, dashboard,
and metrics are published on **127.0.0.1 only**; SOCKS5 is the sole public
port. Optional Prometheus is also localhost-only.

```bash
cp .env.example .env                       # then edit secrets
docker compose up -d                       # socks5 + postgres + nginx
docker compose --profile monitoring up -d  # also start Prometheus
docker compose logs -f socks5
```

`restart: unless-stopped`, healthchecks, and named volumes are preconfigured.
Keep `.env` out of version control (it is gitignored); for stronger isolation
use Docker secrets and reference them instead.

## Kubernetes

A minimal Deployment + Service. Store secrets in a `Secret`, config in a
`ConfigMap`, and use the health endpoints for probes.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: socks5-rs
spec:
  replicas: 3
  selector:
    matchLabels: { app: socks5-rs }
  template:
    metadata:
      labels: { app: socks5-rs }
    spec:
      containers:
        - name: socks5-rs
          image: socks5-rs:latest
          args: ["start", "--pid-file", "/var/lib/socks5/socks5.pid"]
          ports:
            - { containerPort: 1080, name: socks }
            - { containerPort: 8080, name: api }
            - { containerPort: 9090, name: metrics }
          env:
            - { name: SOCKS5_SERVER_LISTEN,  value: "0.0.0.0:1080" }
            - { name: SOCKS5_API_LISTEN,     value: "0.0.0.0:8080" }
            - { name: SOCKS5_METRICS_LISTEN, value: "0.0.0.0:9090" }
            - name: SOCKS5_JWT_SECRET
              valueFrom: { secretKeyRef: { name: socks5-secrets, key: jwt } }
            - name: SOCKS5_DATABASE_URL
              valueFrom: { secretKeyRef: { name: socks5-secrets, key: db-url } }
          livenessProbe:
            httpGet: { path: /livez, port: 9090 }
          readinessProbe:
            httpGet: { path: /readyz, port: 9090 }
          volumeMounts:
            - { name: data, mountPath: /var/lib/socks5 }
      volumes:
        - name: data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: socks5-rs
spec:
  selector: { app: socks5-rs }
  ports:
    - { name: socks, port: 1080, targetPort: 1080 }
```

## Horizontal scaling

- **Stateless proxying.** The proxy holds no cross-connection state that must be
  shared, so you can run many replicas behind an L4 load balancer.
- **Shared database.** Point all replicas at the same PostgreSQL/MySQL instance
  so users, tenants, and usage accounting are consistent. (SQLite is best for
  single-node deployments.)
- **Per-node `SO_REUSEPORT`.** Within a node, multiple workers already balance
  across cores; across nodes, use your load balancer.
- **Metrics.** Scrape each replica's `/metrics`; aggregate in Prometheus/Grafana.

## Database migrations

Migrations run automatically at startup when `database.auto_migrate = true`. To
run them explicitly (e.g. in a CI/CD step or init container):

```bash
socks5-rs --config /etc/socks5/config.yaml migrate
```

## Backups

- **SQLite:** back up the `.db` file (stop the service or use the SQLite backup
  API / filesystem snapshot).
- **PostgreSQL/MySQL:** use your standard dump/replication tooling.

## Zero-downtime config changes

Edit the config file and either wait for the automatic watcher or run
`systemctl reload socks5-rs` / `POST /api/reload`. New connections pick up the
new settings; existing sessions continue undisturbed.
