# socks5-rs Admin Dashboard

A modern **Vue 3 + TypeScript + TailwindCSS** single-page app for managing a
socks5-rs server through its REST API.

## Features

- JWT login against the server's admin credentials.
- **Overview** — live stats (connections, sessions, bytes, auth, denials) with
  auto-refreshing upload/download throughput sparklines.
- **Users** — full CRUD, suspend/activate, usage reset, quota display.
- **Tenants** — multi-tenant CRUD with API-key provisioning.
- **Live Sessions** — real-time table of active TCP/UDP/BIND sessions.
- **Settings** — server status and one-click config hot-reload.

## Develop

```bash
cd dashboard
npm install
npm run dev     # http://localhost:5173, proxies /api to 127.0.0.1:8080
```

Ensure the socks5-rs API is running with an admin password configured:

```bash
export SOCKS5_ADMIN_PASSWORD_HASH="$(socks5-rs hash-password 'admin-pass')"
socks5-rs --config ../config.example.yaml start
```

## Build for production

```bash
npm run build   # outputs to dashboard/dist
```

Point the server at the built assets so it serves the SPA on the API port:

```yaml
# config.yaml
api:
  dashboard_dir: "dashboard/dist"
```

The API server serves the static files with SPA fallback routing, so the
dashboard is available at `http://<api-listen>/`.
