# Security

socks5-rs is **secure by default**: no-auth is disabled, credentials are hashed
with Argon2id, secrets can be supplied via environment variables, and dangerous
destinations are blocked out of the box.

## Secure defaults

- `auth.allow_no_auth = false` — anonymous access is off unless explicitly
  enabled.
- `acl.deny_dst_cidrs` blocks loopback and link-local/metadata ranges in the
  example config (prevents SSRF-style abuse of cloud metadata endpoints).
- `rate_limit` and `brute_force` protection are enabled by default.
- Passwords/API keys are never stored or logged in plaintext.

## Authentication

- **Username/password (RFC 1929).** Verified against Argon2id hashes; the
  comparison is constant-time within Argon2.
- **GSSAPI.** RFC 1961 message framing is honored; a clean abort is returned when
  no mechanism is configured (no broken streams).
- **API.** JWT (HS256) with a configurable TTL, or SHA-256-hashed API keys.
  Enforce a strong `api.jwt_secret` (validated to be ≥16 chars; use 32+ random
  bytes in production) and set it via `SOCKS5_JWT_SECRET`.

## Transport security

- **SOCKS over TLS** wraps the listener with rustls (`tls.enabled`).
- **mTLS** requires and verifies client certificates against a CA bundle
  (`tls.require_client_cert` + `tls.client_ca`), providing certificate-based
  client authentication in addition to (or instead of) passwords.

## Access control

- **Source ACLs.** `allow_cidrs` (whitelist) and `deny_cidrs` (blacklist, wins).
- **Destination ACLs.** `deny_dst_cidrs` and `deny_dst_ports` block egress to
  sensitive networks/ports; enforced against every resolved candidate address,
  so domain-based bypasses are prevented.
- **Geo-IP.** With a GeoLite2 database, filter sources by ISO country
  (`allow_countries` / `deny_countries`).

## Abuse mitigation

- **Rate limiting.** Per-source-IP token bucket on new connections
  (`rate_limit.per_ip_per_second`, `burst`).
- **Brute-force bans.** After `max_failures` auth failures within `window`, the
  source IP is banned for `ban_duration`. Bans are enforced before any protocol
  work on subsequent connections.
- **fail2ban integration.** Set `brute_force.ban_log` to append
  `TIMESTAMP BAN <ip>` lines a fail2ban jail can consume to add firewall drops.

## Logging & audit

Structured JSON logs record logins, requests (command + target), session
close with byte counts, authentication outcomes, ACL decisions, and bans —
suitable for shipping to a SIEM.

## Operational hardening

- Bind the **API and metrics** endpoints to localhost or a management network;
  never expose them publicly without an authenticating reverse proxy.
- Run under the provided **systemd unit**, which applies `NoNewPrivileges`,
  `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute`, a minimal
  `CapabilityBoundingSet` (`CAP_NET_BIND_SERVICE`), and namespace restrictions.
- Store secrets in `/etc/socks5/socks5.env` (mode `0600`) or a secrets manager,
  not in the config file.
- The binary forbids `unsafe` crate-wide except for a couple of audited POSIX
  FFI calls (signal delivery, page-size lookup).

## Reporting vulnerabilities

Please report security issues privately to the maintainers rather than opening a
public issue.
