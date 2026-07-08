# REST API

The management API is served by the `api` server (default `127.0.0.1:8080`).
All responses are JSON. Errors use `{ "error": "message" }` with an appropriate
HTTP status.

## Authentication

Two schemes are accepted on protected endpoints:

- **JWT bearer** — obtain a token from `POST /api/login`, then send
  `Authorization: Bearer <token>`.
- **API key** — send `X-API-Key: <key>`. Static keys are configured under
  `api.api_keys`; tenant keys are matched against the database by SHA-256 hash.

### `POST /api/login`
```bash
curl -X POST http://127.0.0.1:8080/api/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"your-password"}'
```
```json
{ "token": "eyJ...", "token_type": "Bearer", "expires_in": 3600 }
```

The admin password is verified against `api.admin_password_hash` (Argon2).
Generate one with `socks5-rs hash-password '...'`.

## Server & statistics

| Method | Path | Description |
|---|---|---|
| GET | `/api/server/info` | Name, version, listen addr, workers, TLS/UDP flags |
| GET | `/api/stats` | Live counters (connections, sessions, bytes, auth, ACL) |
| GET | `/api/sessions` | Snapshot of live sessions |
| GET | `/api/connections` | Alias of `/api/sessions` |
| POST | `/api/reload` | Hot-reload configuration from disk |

```bash
curl -H "authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/stats
```

## Users

| Method | Path | Description |
|---|---|---|
| GET | `/api/users?tenant_id=&limit=&offset=` | List users |
| POST | `/api/users` | Create a user |
| GET | `/api/users/:id` | Fetch a user |
| PUT | `/api/users/:id` | Update a user (partial) |
| DELETE | `/api/users/:id` | Delete a user |
| GET | `/api/users/:id/usage` | Upload/download/total usage + live concurrency |
| POST | `/api/users/:id/reset-bandwidth` | Reset usage counters |

Create:
```bash
curl -X POST http://127.0.0.1:8080/api/users \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{
        "username": "carol",
        "password": "carol-pw",
        "concurrent_limit": 5,
        "bandwidth_limit": 10737418240,
        "speed_limit": 0,
        "tags": ["team-a"],
        "notes": "created via API"
      }'
```

Update (any subset of fields):
```bash
curl -X PUT http://127.0.0.1:8080/api/users/<uuid> \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"status":"suspended","bandwidth_limit":0}'
```

`status` is one of `active`, `suspended`, `disabled`. `reset_cycle` is one of
`none`, `daily`, `weekly`, `monthly`. Passwords are never returned.

## Tenants (multi-tenant / SaaS)

| Method | Path | Description |
|---|---|---|
| GET | `/api/tenants` | List tenants |
| POST | `/api/tenants` | Create a tenant (returns its record; API key is hashed) |
| GET | `/api/tenants/:id` | Fetch a tenant |
| DELETE | `/api/tenants/:id` | Delete a tenant |
| GET | `/api/tenants/:id/stats` | Aggregate user count + upload/download |

```bash
curl -X POST http://127.0.0.1:8080/api/tenants \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"Acme","api_key":"acme-secret-key","user_limit":100}'
```

The tenant can thereafter call tenant-scoped endpoints with
`X-API-Key: acme-secret-key`.

## Observability (no auth)

| Method | Path | Description |
|---|---|---|
| GET | `/metrics` | Prometheus exposition |
| GET | `/health`, `/healthz` | Basic health |
| GET | `/livez` | Liveness (always OK while the process runs) |
| GET | `/readyz` | Readiness (verifies DB connectivity when enabled) |

These are also exposed on the dedicated metrics server (`metrics.listen`,
default `127.0.0.1:9090`). Restrict them to trusted networks.

## Dashboard

When `api.dashboard_dir` points at a built SPA, its static assets are served
from the API server with SPA fallback routing. See
[`dashboard/`](../dashboard) and [DEPLOYMENT.md](DEPLOYMENT.md).
