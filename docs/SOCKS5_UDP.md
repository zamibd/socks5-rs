# SOCKS5 UDP relay — RFC compliance

This document describes how **socks5-rs** handles UDP ASSOCIATE and SOCKS UDP
framing, including deliberate deviations from optional parts of the protocol.

## Supported behavior

- **UDP ASSOCIATE** (RFC 1928 §7): the server binds a UDP relay socket, returns
  its address on the TCP control connection, and forwards datagrams between the
  client and remote peers while the control connection stays open.
- **SOCKS UDP header**: `RSV` (2 bytes, must be `0x0000`), `FRAG` (1 byte),
  `ATYP`, destination address, port, then payload.
- **Fragment field `FRAG = 0`**: full support — datagrams are relayed as-is.
- **IPv4 and IPv6** destination addresses in UDP headers (per `ATYP`).

## Fragment reassembly (`FRAG != 0`)

RFC 1928 allows senders to split a logical UDP payload across multiple datagrams
using the `FRAG` field. **socks5-rs does not reassemble fragments.**

Datagrams with **`FRAG != 0` are dropped** at the relay (see `src/server/udp.rs`).
This matches common production proxy behavior: virtually all modern clients send
`FRAG = 0`, and reassembly adds memory accounting, timeout state, and abuse
surface area.

If you require fragment reassembly, open an issue or build a custom relay path;
it is not on the default roadmap.

## Client guidance

- Always send **`FRAG = 0`**.
- Keep the TCP control connection open for the lifetime of UDP relay use.
- Send UDP payloads to the **bound relay address** returned in the ASSOCIATE reply,
  not to the SOCKS5 TCP listener port.

## UDP behind NAT / Docker (VoIP, WhatsApp calls)

VoIP apps carry call **media over UDP** via `UDP ASSOCIATE`. When the proxy runs
behind NAT or in a Docker bridge network, two things must be configured or calls
stay stuck at "connecting…" even though TCP `CONNECT` works:

1. **Advertised relay IP.** The `UDP ASSOCIATE` reply tells the client which
   address to send datagrams to. By default this is the relay socket's bind IP,
   which inside a Docker bridge is a container-internal address (e.g.
   `172.18.0.x`) the client cannot reach. Set `udp.advertised_ip` (or
   `SOCKS5_UDP_ADVERTISED_IP`) to the server's **public IP**.
2. **Published UDP ports.** The relay binds a UDP port that must be reachable
   from the client. In bridge networking Docker only forwards published ports, so
   pin a fixed range with `udp.relay_port_min`/`udp.relay_port_max` (or
   `SOCKS5_UDP_RELAY_PORT_MIN`/`MAX`) and publish it: `-p 41000-41010:41000-41010/udp`.

### docker-compose

```env
# .env
SOCKS5_UDP_ADVERTISED_IP=203.0.113.10   # this server's public IP
SOCKS5_UDP_RELAY_PORT_MIN=41000
SOCKS5_UDP_RELAY_PORT_MAX=41010
```

`docker-compose.yml` already publishes the range as `MIN-MAX/udp` and passes the
env vars through. Each concurrent UDP association consumes one port from the
range, so size it to your expected simultaneous UDP users.

### Host networking (alternative)

Running the container with `network_mode: host` avoids bridge NAT entirely; then
ephemeral relay ports work and `advertised_ip` can be left unset (the bind IP is
already routable). This exposes all listeners on the host, so use firewall rules.

### Firewall

Open the published UDP range (e.g. `41000-41010/udp`) in the host/cloud firewall
in addition to the SOCKS5 TCP port.

## Related configuration

See `udp` settings in `config.example.yaml` and `docs/CONFIG.md` for timeouts and
buffer sizes on the UDP relay path.
