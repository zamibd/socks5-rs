# Performance & tuning

socks5-rs is designed for high connection counts, low latency, and low memory
use. This guide covers the built-in optimizations and how to tune the host.

## Design choices

- **Async, work-stealing runtime.** Tokio's multi-threaded scheduler drives all
  I/O; on Linux this uses `epoll`. Blocking is avoided on the hot path.
- **`SO_REUSEPORT` multi-worker accept.** Each worker owns its own listening
  socket bound to the same port, letting the kernel load-balance new connections
  across cores without a shared accept mutex. Controlled by `server.workers`
  (default: one per logical CPU) and `server.reuse_port`.
- **Pooled relay buffers.** The bidirectional relay draws fixed-size buffers from
  a recycled pool (`server.buffer_size`, `server.buffer_pool_size`), keeping the
  copy loop allocation-free under load.
- **Lock-light concurrency.** `DashMap` (sharded) and atomics back the session
  registry, per-IP limiters, and concurrency counters; hot config reads go
  through an `ArcSwap` with zero reader locking.
- **TCP tuning.** `TCP_NODELAY` and keepalive are applied to accepted and
  upstream sockets (`server.tcp_nodelay`, `server.tcp_keepalive*`).
- **Happy Eyeballs.** Parallel IPv4/IPv6 connection racing minimizes tail latency
  on dual-stack destinations.
- **Bounded work.** Handshake/connect/idle timeouts and a global connection
  semaphore prevent resource exhaustion.

## Kernel / OS tuning (Linux)

Raise file-descriptor and connection limits for millions of sockets:

```bash
# /etc/security/limits.d/socks5.conf
socks5   soft   nofile   1048576
socks5   hard   nofile   1048576
```

```bash
# /etc/sysctl.d/99-socks5.conf
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 250000
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
fs.file-max = 2097152
```
```bash
sudo sysctl --system
```

The systemd unit sets `LimitNOFILE=1048576`; the Docker Compose file sets the
equivalent `ulimits`.

## Configuration knobs

| Goal | Setting |
|---|---|
| Saturate all cores | `server.workers: 0` + `server.reuse_port: true` |
| Throughput on big transfers | Increase `server.buffer_size` (e.g. 64–256 KiB) |
| Many short connections | Increase `server.buffer_pool_size`, keep buffers small |
| Lower latency | `server.tcp_nodelay: true`, tune `happy_eyeballs_delay` |
| Reclaim idle resources | Lower `server.idle_timeout` |
| DNS-heavy workloads | Enable `dns.cache`, size `dns.cache_size` |

## Building for production

The release profile enables thin LTO, a single codegen unit, symbol stripping,
and `panic = "abort"`:

```bash
cargo build --release
# For your exact CPU:
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

## Benchmarking

Micro-benchmarks of the protocol hot paths:

```bash
cargo bench
```

For end-to-end load, drive real traffic through the proxy and watch `/metrics`
(`socks5_active_connections`, `socks5_bytes_*`, `socks5_connections_total`). Tools
such as `wrk`, `vegeta`, or a custom SOCKS load generator work well behind the
proxy.

## Memory

Steady-state memory scales with concurrent connections × buffer usage plus the
DNS cache. With the defaults (32 KiB buffers, pooled), memory stays flat under
churn because buffers are recycled rather than reallocated.
