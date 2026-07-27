# Alternate transports and experimental backends

socks5-rs exposes the core SOCKS5 server on `server.listen`. Optional transports
and performance backends are configured under `transport` in YAML.

## HTTP CONNECT (`transport` feature)

```yaml
transport:
  http_connect_listen: "0.0.0.0:8080"
```

Clients send a standard HTTP/1.1 `CONNECT host:port` request. On success the
server responds with `HTTP/1.1 200 Connection Established` and relays bytes
bidirectionally. This is **not** SOCKS5 framing — it is RFC 7231 tunnel semantics.

### Authentication

The listener enforces the same `auth` policy as the SOCKS5 port. Credentials
travel in a `Proxy-Authorization: Basic base64(user:pass)` header, which is what
`curl -x http://user:pass@host:8080` and every standard HTTP proxy client sends:

```bash
curl -x http://alice:secret@proxy.example.com:8080 https://example.com
```

With `auth.enable_userpass: true` (the default) a request without valid
credentials is answered with `407 Proxy Authentication Required` and a
`Proxy-Authenticate: Basic` challenge, before any upstream socket is opened.
Failures count toward the same per-source `brute_force` ban as SOCKS5, and the
session is subject to the user's concurrency limit and bandwidth quota.

Set `auth.allow_no_auth: true` to accept unauthenticated tunnels. Only do that
on a loopback or otherwise restricted bind address — on a public interface it
makes the listener an open proxy.

Build with:

```bash
cargo build --features transport
```

## WebSocket SOCKS5 (`transport-ws` feature)

```yaml
transport:
  websocket_listen: "0.0.0.0:8081"
```

After the WebSocket upgrade, **binary frames** carry the SOCKS5 byte stream
(greeting, auth, requests). Text frames are also accepted for small test clients.

```bash
cargo build --features transport,transport-ws
```

## QUIC (`transport-quic` feature)

```yaml
transport:
  quic_listen: "0.0.0.0:8443"
```

QUIC listener support is experimental. The feature enables `quinn` dependencies;
full client interoperability is not guaranteed in v0.1.

## Transparent proxy / TPROXY (`transport-tproxy` feature)

```yaml
transport:
  transparent_proxy: true
```

True transparent interception on Linux requires:

- `CAP_NET_ADMIN`
- `iptables` or `nftables` rules redirecting traffic to the proxy
- Original-destination lookup (`SO_ORIGINAL_DST`)

The `transport-tproxy` feature currently logs configuration and documents
requirements; production TPROXY integration is deployment-specific.

## Connection multiplexing (`transport.smux`)

SOCKS5 RFC 1928 defines **one request per logical flow** on a TCP connection
(connection reuse allows sequential requests, not parallel multiplexing).

`transport.smux: true` reserves configuration for future **application-level**
stream multiplexing (e.g. SMUX) on non-SOCKS5 tunnels. It does not change
standard SOCKS5 wire behavior.

## io_uring (`io-uring` feature / `transport.io_uring`)

On Linux, Tokio uses epoll via mio. Setting `transport.io_uring: true` records
intent to prefer an io_uring-backed relay when available. The current release
uses Tokio’s async I/O for all relays; dedicated io_uring integration is planned
without changing the default build.

## Zero-copy relay (`splice` feature)

```yaml
server:
  zero_copy_splice: true
```

On Linux with `--features splice`, the `splice(2)` relay path is available in
`net::splice` for TCP-to-TCP pairs. The generic CONNECT relay falls back to
pooled userspace copy when either side is TLS or a custom stream wrapper.

## TCP Fast Open

```yaml
server:
  tcp_fastopen: true
```

Enables best-effort `TCP_FASTOPEN_CONNECT` on outbound upstream connects (Linux).

## Connection reuse

```yaml
server:
  connection_reuse: false  # default
```

After a CONNECT relay completes, the same authenticated TCP connection may issue
another SOCKS5 request.

This is off by default because it is incompatible with correct tunnel
end-of-stream semantics. Holding the client connection open for a possible second
request means the relay cannot forward the upstream's FIN, so TCP half-close does
not work and a client reading an EOF-delimited response (`Connection: close`)
waits for the idle timeout instead of the origin's close. Ordinary SOCKS5 clients
open a fresh connection per CONNECT and never benefit from reuse.
