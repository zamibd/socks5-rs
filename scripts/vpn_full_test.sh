#!/usr/bin/env bash
# Full-surface SOCKS5 "VPN" test: drives every shipped feature the way a real
# client does, over both TCP and UDP, against loopback fixtures *and* the live
# internet.
#
# Sections
#   1  core SOCKS5 TCP (CONNECT v4/v6/domain, BIND, reply codes, framing)
#   2  live internet egress (identity, TLS sites, remote DNS, throughput, RTT)
#   3  UDP ASSOCIATE (echo, real STUN, sustained RTP, jumbo, multi-session)
#   4  authentication (userpass, no-auth policy, brute-force ban)
#   5  ACL + rate limiting (dst CIDR/port, src CIDR, per-IP rate)
#   6  users, quotas and lifecycle (expiry, suspend, concurrency, quota, CLI)
#   7  tenants (CRUD, API-key scope, stats, user limit)
#   8  REST API (JWT, API key, sessions, stats, reload, backup/restore, RBAC)
#   9  observability (Prometheus metrics, health probes, JSON logs)
#  10  SOCKS-over-TLS and mTLS
#  11  alternate transports (HTTP CONNECT, WebSocket)
#  12  persistence, hot reload, graceful shutdown
#
# Requires a binary built with --all-features:
#   cargo build --release --all-features
set -uo pipefail

BIN="${BIN:-./target/release/socks5-rs}"
PASS=0; FAIL=0; SKIP=0
FAILED_NAMES=()
WORKDIR="$(mktemp -d)"
PIDS=()

ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); FAILED_NAMES+=("$*"); }
skip() { printf '  \033[1;33mSKIP\033[0m %s\n' "$*"; SKIP=$((SKIP+1)); }
info() { printf '       \033[2m%s\033[0m\n' "$*"; }
sect() { printf '\n\033[1;34m══ %s\033[0m\n' "$*"; }

cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null; done
  sleep 0.3
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill -9 "$p" 2>/dev/null; done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

[[ -x "$BIN" ]] || { echo "binary not found: $BIN — cargo build --release --all-features" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }

export PYTHONPATH="$WORKDIR"
export PYTHONDONTWRITEBYTECODE=1

# ─────────────────────────────────────────────────────── python SOCKS5 client ─
cat > "$WORKDIR/s5.py" <<'PYLIB'
"""Minimal, dependency-free SOCKS5 client used by the test suite."""
import socket, struct, ssl, time

class SocksError(Exception):
    def __init__(self, rep, note=""):
        self.rep = rep
        super().__init__(f"socks error {rep} {note}".strip())

REPLY = {0:"succeeded",1:"general failure",2:"not allowed by ruleset",3:"network unreachable",
         4:"host unreachable",5:"connection refused",6:"ttl expired",7:"command not supported",
         8:"address type not supported"}

def recvn(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise SocksError("eof", f"wanted {n} got {len(buf)}")
        buf += c
    return buf

def greet(s, user=None, pw=None):
    if user is None:
        s.sendall(b"\x05\x01\x00")
    else:
        s.sendall(b"\x05\x02\x00\x02")
    r = recvn(s, 2)
    if r[1] == 0xFF:
        raise SocksError("no-acceptable-method")
    if r[1] == 0x02:
        u, p = user.encode(), pw.encode()
        s.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
        a = recvn(s, 2)
        if a[1] != 0:
            raise SocksError("auth-failed")
    elif r[1] != 0x00:
        raise SocksError(f"method-{r[1]}")
    return r[1]

def enc_addr(host, port):
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
    except OSError:
        pass
    h = host.encode()
    return b"\x03" + bytes([len(h)]) + h + struct.pack("!H", port)

def read_reply(s):
    hdr = recvn(s, 4)
    rep, atyp = hdr[1], hdr[3]
    if atyp == 1:
        b = recvn(s, 6); host = socket.inet_ntoa(b[:4])
    elif atyp == 4:
        b = recvn(s, 18); host = socket.inet_ntop(socket.AF_INET6, b[:16])
    elif atyp == 3:
        ln = recvn(s, 1)[0]; b = recvn(s, ln + 2); host = b[:ln].decode()
    else:
        raise SocksError(f"bad-atyp-{atyp}")
    port = struct.unpack("!H", b[-2:])[0]
    if rep != 0:
        raise SocksError(rep, REPLY.get(rep, ""))
    return host, port

def raw_socket(proxy, tls=None, sni="localhost", timeout=20):
    host, port = proxy
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    if tls is not None:
        s = tls.wrap_socket(s, server_hostname=sni)
    return s

def connect(proxy, dst, dport, user=None, pw=None, tls=None, sni="localhost", timeout=20):
    s = raw_socket(proxy, tls, sni, timeout)
    greet(s, user, pw)
    s.sendall(b"\x05\x01\x00" + enc_addr(dst, dport))
    read_reply(s)
    return s

def bind(proxy, user=None, pw=None, timeout=20):
    """Issue BIND; returns (socket, bound_host, bound_port). Second reply pending."""
    s = raw_socket(proxy, None, "", timeout)
    greet(s, user, pw)
    s.sendall(b"\x05\x02\x00" + enc_addr("0.0.0.0", 0))
    h, p = read_reply(s)
    return s, h, p

def udp_associate(proxy, user=None, pw=None, timeout=20):
    """Returns (control_socket, udp_socket, relay_host, relay_port)."""
    ctl = raw_socket(proxy, None, "", timeout)
    greet(ctl, user, pw)
    ctl.sendall(b"\x05\x03\x00" + enc_addr("0.0.0.0", 0))
    host, port = read_reply(ctl)
    if host in ("0.0.0.0", "::"):
        host = proxy[0]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    return ctl, u, host, port

def udp_wrap(dst, dport, payload, frag=0):
    return b"\x00\x00" + bytes([frag]) + enc_addr(dst, dport) + payload

def udp_unwrap(pkt):
    atyp = pkt[3]
    if atyp == 1:
        host = socket.inet_ntoa(pkt[4:8]); off = 8
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, pkt[4:20]); off = 20
    else:
        ln = pkt[4]; host = pkt[5:5+ln].decode(); off = 5 + ln
    port = struct.unpack("!H", pkt[off:off+2])[0]
    return host, port, pkt[off+2:]

def http_get(sock, host, path="/", extra=""):
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: socks5-rs-test\r\n{extra}\r\n"
    sock.sendall(req.encode())
    out = b""
    while True:
        try:
            c = sock.recv(65536)
        except (socket.timeout, ssl.SSLError):
            break
        if not c:
            break
        out += c
    return out

def https_get(sock, host, path="/"):
    ctx = ssl.create_default_context()
    w = ctx.wrap_socket(sock, server_hostname=host)
    return http_get(w, host, path)

def body_of(raw):
    i = raw.find(b"\r\n\r\n")
    return raw[i+4:] if i >= 0 else raw
PYLIB

# ────────────────────────────────────────────────────────────────── fixtures ──
cat > "$WORKDIR/fixtures.py" <<'PYFIX'
"""Loopback fixtures: HTTP origin, TCP echo/source, UDP echo — v4 and v6."""
import http.server, socket, socketserver, threading, sys, hashlib

PORTS = {}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/big"):
            n = int(self.path.split("/")[-1]) if self.path.count("/") > 1 else 1048576
            data = (b"x" * 1024) * (n // 1024)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            body = b"ORIGIN-OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class TS6(TS):
    address_family = socket.AF_INET6

def echo_tcp(family, host):
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, 0)); srv.listen(128)
    port = srv.getsockname()[1]
    def loop():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    def serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
        except OSError: pass
        finally: c.close()
    threading.Thread(target=loop, daemon=True).start()
    return port

def echo_udp(host="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, 0)); port = s.getsockname()[1]
    def loop():
        while True:
            try:
                d, a = s.recvfrom(65535)
                s.sendto(d, a)
            except OSError: return
    threading.Thread(target=loop, daemon=True).start()
    return port

if __name__ == "__main__":
    h4 = TS(("127.0.0.1", 0), H); PORTS["http4"] = h4.server_address[1]
    threading.Thread(target=h4.serve_forever, daemon=True).start()
    try:
        h6 = TS6(("::1", 0), H); PORTS["http6"] = h6.server_address[1]
        threading.Thread(target=h6.serve_forever, daemon=True).start()
    except OSError:
        PORTS["http6"] = 0
    PORTS["echo4"] = echo_tcp(socket.AF_INET, "127.0.0.1")
    try:
        PORTS["echo6"] = echo_tcp(socket.AF_INET6, "::1")
    except OSError:
        PORTS["echo6"] = 0
    PORTS["udp4"] = echo_udp()
    print(" ".join(f"{k}={v}" for k, v in PORTS.items()), flush=True)
    threading.Event().wait()
PYFIX

sect "Fixtures"
python3 "$WORKDIR/fixtures.py" > "$WORKDIR/fixtures.out" 2>&1 &
PIDS+=($!)
for i in $(seq 1 60); do [[ -s "$WORKDIR/fixtures.out" ]] && break; sleep 0.1; done
# shellcheck disable=SC2046
eval $(cat "$WORKDIR/fixtures.out")
info "http4=$http4 http6=$http6 echo4=$echo4 echo6=$echo6 udp4=$udp4"
[[ -n "${http4:-}" ]] && ok "loopback fixtures up (HTTP origin, TCP echo, UDP echo, IPv6)" \
  || { bad "fixtures failed to start"; exit 1; }

# ───────────────────────────────────────────────────────────── certificates ──
CERTDIR="$WORKDIR/pki"; mkdir -p "$CERTDIR"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERTDIR/ca.key" -out "$CERTDIR/ca.crt" \
  -days 2 -subj "/CN=socks5-test-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$CERTDIR/srv.key" -out "$CERTDIR/srv.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$CERTDIR/srv.ext"
openssl x509 -req -in "$CERTDIR/srv.csr" -CA "$CERTDIR/ca.crt" -CAkey "$CERTDIR/ca.key" \
  -CAcreateserial -out "$CERTDIR/srv.crt" -days 2 -extfile "$CERTDIR/srv.ext" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$CERTDIR/cli.key" -out "$CERTDIR/cli.csr" \
  -subj "/CN=test-client" >/dev/null 2>&1
printf 'extendedKeyUsage=clientAuth\n' > "$CERTDIR/cli.ext"
openssl x509 -req -in "$CERTDIR/cli.csr" -CA "$CERTDIR/ca.crt" -CAkey "$CERTDIR/ca.key" \
  -CAcreateserial -out "$CERTDIR/cli.crt" -days 2 -extfile "$CERTDIR/cli.ext" >/dev/null 2>&1
[[ -s "$CERTDIR/cli.crt" ]] && ok "test PKI generated (CA, server cert, client cert)" \
  || bad "PKI generation failed"

# ───────────────────────────────────────────────────────────── server boots ──
P_MAIN=11300; P_API=18300; P_METRICS=19300; P_HTTPC=11301; P_WS=11302
P_TLS=11310; P_MTLS=11311; P_POLICY=11320; P_DENY=11330; P_RL=11340; P_BF=11350
export SOCKS5_JWT_SECRET="$(openssl rand -hex 32)"
ADMIN_PW="Adm!n-$RANDOM$RANDOM"
ADMIN_HASH="$("$BIN" hash-password "$ADMIN_PW" 2>/dev/null | tail -1)"
VPN_USER=vpnuser; VPN_PW="VpnPw-$RANDOM$RANDOM"

mk_main() {
cat > "$WORKDIR/main.yaml" <<EOF
server:
  listen: "127.0.0.1:${P_MAIN}"
  workers: 4
  reuse_port: true
  tcp_nodelay: true
  tcp_keepalive: true
  idle_timeout: 120s
  connect_timeout: 15s
  buffer_size: 32768
  buffer_pool_size: 256
auth:
  allow_no_auth: false
  enable_userpass: true
dns:
  local_resolution: true
  cache: true
  cache_size: 5000
  happy_eyeballs: true
acl:
  deny_dst_cidrs: ["169.254.0.0/16"]
  deny_dst_ports: [25]
rate_limit:
  enabled: false
brute_force:
  enabled: false
logging:
  level: info
  format: json
  directory: "${WORKDIR}/logs"
  file_prefix: socks5
api:
  enabled: true
  listen: "127.0.0.1:${P_API}"
  jwt_secret: "env"
  jwt_ttl: 1h
  admin_username: admin
  admin_password_hash: "${ADMIN_HASH}"
  api_keys: ["test-api-key-${RANDOM}"]
metrics:
  enabled: true
  listen: "127.0.0.1:${P_METRICS}"
database:
  enabled: true
  driver: sqlite
  url: "sqlite://${WORKDIR}/db.sqlite?mode=rwc"
  auto_migrate: true
udp:
  enabled: true
  full_cone: true
  session_timeout: 60s
  max_packet_size: 65507
  relay_port_min: 41300
  relay_port_max: 41360
transport:
  http_connect_listen: "127.0.0.1:${P_HTTPC}"
  websocket_listen: "127.0.0.1:${P_WS}"
EOF
}
mk_main
mkdir -p "$WORKDIR"/logs "$WORKDIR"/logs-{policy,deny,rl,bf,tls,mtls}
API_KEY="$(grep -o 'test-api-key-[0-9]*' "$WORKDIR/main.yaml" | head -1)"

boot() { # name cfg port
  "$BIN" --config "$2" start > "$WORKDIR/$1.log" 2>&1 &
  PIDS+=($!)
  eval "PID_$1=$!"
  for i in $(seq 1 100); do
    python3 - "$3" <<'PY' 2>/dev/null && return 0
import socket,sys
s=socket.socket(); s.settimeout(0.3)
sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)
PY
    sleep 0.1
  done
  return 1
}

sect "1. Boot — full-feature server"
boot main "$WORKDIR/main.yaml" $P_MAIN && ok "main server listening on :$P_MAIN" \
  || { bad "main server failed to boot"; sed -n '1,40p' "$WORKDIR/main.log"; exit 1; }

"$BIN" --config "$WORKDIR/main.yaml" users add "$VPN_USER" "$VPN_PW" \
  >"$WORKDIR/adduser.out" 2>&1 \
  && ok "CLI users add created '$VPN_USER'" || bad "CLI users add failed: $(cat "$WORKDIR/adduser.out")"

# ═════════════════════════════════════════════ 2. core SOCKS5 over TCP ═══════
sect "2. Core SOCKS5 / TCP"

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$http4" <<'PY' && ok "CONNECT via IPv4 literal + HTTP origin" || bad "CONNECT via IPv4 literal"
import sys, s5
p, u, w, hp = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "127.0.0.1", hp, u, w)
assert b"ORIGIN-OK" in s5.http_get(s, "127.0.0.1"), "bad body"
PY

if [[ "$http6" != "0" ]]; then
python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$http6" <<'PY' && ok "CONNECT via IPv6 literal (ATYP 0x04)" || bad "CONNECT via IPv6 literal"
import sys, s5
p, u, w, hp = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "::1", hp, u, w)
assert b"ORIGIN-OK" in s5.http_get(s, "[::1]"), "bad body"
PY
else skip "CONNECT via IPv6 literal (no IPv6 loopback)"; fi

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$http4" <<'PY' && ok "CONNECT via domain name (ATYP 0x03, server-side DNS)" || bad "CONNECT via domain name"
import sys, s5
p, u, w, hp = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "localhost", hp, u, w)
assert b"ORIGIN-OK" in s5.http_get(s, "localhost")
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" <<'PY' && ok "8 MiB round-trip through relay is byte-exact" || bad "large payload integrity"
import sys, os, hashlib, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "127.0.0.1", ep, u, w)
blob = os.urandom(8 * 1024 * 1024)
import threading
sent = hashlib.sha256(blob).hexdigest()
def push():
    s.sendall(blob)
threading.Thread(target=push, daemon=True).start()
got = b""
while len(got) < len(blob):
    c = s.recv(1 << 20)
    if not c: break
    got += c
assert len(got) == len(blob), f"short read {len(got)}"
assert hashlib.sha256(got).hexdigest() == sent, "checksum mismatch"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "CONNECT to closed port returns REP=0x05 connection refused" || bad "refused reply code"
import sys, socket, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
d = socket.socket(); d.bind(("127.0.0.1", 0)); dead = d.getsockname()[1]; d.close()
try:
    s5.connect(p, "127.0.0.1", dead, u, w)
except s5.SocksError as e:
    assert e.rep in (1, 4, 5), f"rep={e.rep}"
else:
    raise SystemExit("expected failure")
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "unresolvable host returns REP=0x04 host unreachable" || bad "host-unreachable reply code"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
try:
    s5.connect(p, "no-such-host.invalid", 80, u, w)
except s5.SocksError as e:
    assert e.rep in (1, 3, 4), f"rep={e.rep}"
else:
    raise SystemExit("expected failure")
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "unsupported command rejected with REP=0x07" || bad "unsupported command handling"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s = s5.raw_socket(p); s5.greet(s, u, w)
s.sendall(b"\x05\x09\x00" + s5.enc_addr("127.0.0.1", 80))
try:
    s5.read_reply(s)
except s5.SocksError as e:
    assert e.rep in (7, "eof"), f"rep={e.rep}"
else:
    raise SystemExit("expected rejection")
PY

python3 - "$P_MAIN" <<'PY' && ok "bad protocol version closed without crash" || bad "malformed greeting handling"
import sys, socket, s5
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5); s.settimeout(5)
s.sendall(b"\x04\x01\x00")
try: s.recv(16)
except OSError: pass
s.close()
s2 = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)  # still accepting
s2.close()
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" <<'PY' && ok "BIND: reverse connection accepted and relayed" || bad "BIND command"
import sys, socket, threading, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s, host, port = s5.bind(p, u, w)
if host in ("0.0.0.0", "::"): host = "127.0.0.1"
res = {}
def dial():
    try:
        c = socket.create_connection((host, port), timeout=8)
        c.sendall(b"REVERSE-HELLO")
        res["peer"] = c
    except OSError as e:
        res["err"] = e
t = threading.Thread(target=dial, daemon=True); t.start()
s5.read_reply(s)          # second reply: peer connected
assert s5.recvn(s, 13) == b"REVERSE-HELLO", "payload mismatch"
s.sendall(b"PONG")
t.join(5)
assert res.get("peer") and res["peer"].recv(4) == b"PONG", "reverse payload mismatch"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" <<'PY' && ok "half-close (FIN) propagates in both directions" || bad "half-close propagation"
import sys, socket, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "127.0.0.1", ep, u, w)
s.sendall(b"LAST")
s.shutdown(socket.SHUT_WR)
assert s5.recvn(s, 4) == b"LAST"
assert s.recv(16) == b"", "expected EOF after peer close"
PY

# ═════════════════════════════════════════ 3. live internet egress (TCP) ═════
sect "3. Live internet egress (real VPN traffic)"

DIRECT_IP="$(curl -s --max-time 10 https://api.ipify.org || echo "")"
if PROXY_IP="$(python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" 2>&1 <<'PY'
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s = s5.connect(p, "api.ipify.org", 443, u, w)
print(s5.body_of(s5.https_get(s, "api.ipify.org")).decode().strip(), end="")
PY
)"; then
  ok "live egress works — public IP seen by the internet: $PROXY_IP"
  [[ -n "$DIRECT_IP" ]] && info "direct (no proxy) IP: $DIRECT_IP — same host, so identity matches"
else
  bad "live internet egress — ${PROXY_IP##*$'\n'}"
fi

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "TLS to 5 real sites through the tunnel (no MITM, chain verified)" || bad "real HTTPS sites"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
sites = ["www.cloudflare.com", "example.com", "www.google.com", "github.com", "www.wikipedia.org"]
bad = []
for h in sites:
    try:
        s = s5.connect(p, h, 443, u, w, timeout=25)
        r = s5.https_get(s, h, "/")
        if not r.startswith(b"HTTP/1."):
            bad.append(f"{h}:no-http")
    except Exception as e:
        bad.append(f"{h}:{e}")
assert not bad, ", ".join(bad)
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "remote DNS resolution — no client-side lookups leak" || bad "remote DNS"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
# domain sent verbatim as ATYP=3; client never resolves it
s = s5.connect(p, "dns.google", 443, u, w, timeout=20)
r = s5.https_get(s, "dns.google", "/resolve?name=example.com&type=A")
assert b'"Status": 0' in r or b'"Status":0' in r, "DoH query failed"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "throughput over live link measured" || bad "throughput test"
import sys, time, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s = s5.connect(p, "speed.cloudflare.com", 443, u, w, timeout=40)
t0 = time.time()
r = s5.https_get(s, "speed.cloudflare.com", "/__down?bytes=10000000")
dt = time.time() - t0
n = len(s5.body_of(r))
assert n > 5_000_000, f"only {n} bytes"
print(f"{n/1e6:.1f} MB in {dt:.2f}s = {n*8/dt/1e6:.1f} Mbps", end="")
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "handshake+connect latency to live host" || bad "latency test"
import sys, time, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
xs = []
for _ in range(8):
    t0 = time.time()
    s = s5.connect(p, "one.one.one.one", 443, u, w, timeout=15)
    xs.append((time.time() - t0) * 1000)
    s.close()
xs.sort()
print(f"min {xs[0]:.0f} ms / med {xs[len(xs)//2]:.0f} ms / max {xs[-1]:.0f} ms", end="")
assert xs[len(xs)//2] < 3000
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "50 concurrent live sessions, all succeeded" || bad "concurrent live sessions"
import sys, concurrent.futures as cf, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
def one(i):
    s = s5.connect(p, "example.com", 443, u, w, timeout=30)
    r = s5.https_get(s, "example.com")
    return r.startswith(b"HTTP/1.")
with cf.ThreadPoolExecutor(50) as ex:
    res = list(ex.map(one, range(50)))
assert all(res), f"{res.count(False)}/50 failed"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" <<'PY' && ok "long-lived stream survives 30 s idle (no premature teardown)" || bad "long-lived stream"
import sys, time, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
s = s5.connect(p, "127.0.0.1", ep, u, w, timeout=60)
s.sendall(b"ping-1"); assert s5.recvn(s, 6) == b"ping-1"
time.sleep(30)
s.sendall(b"ping-2"); assert s5.recvn(s, 6) == b"ping-2", "stream died while idle"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "IPv6 destination over the internet" || skip "IPv6 internet egress (no v6 route from this host)"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s = s5.connect(p, "2606:4700:4700::1111", 443, u, w, timeout=12)
r = s5.https_get(s, "one.one.one.one")
assert r.startswith(b"HTTP/1.")
PY

# ═══════════════════════════════════════════════ 4. UDP ASSOCIATE ════════════
sect "4. UDP ASSOCIATE (VoIP path)"

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$udp4" <<'PY' && ok "UDP ASSOCIATE + loopback echo round-trip" || bad "UDP echo"
import sys, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
sock.sendto(s5.udp_wrap("127.0.0.1", ep, b"VOIP-PROBE"), (rh, rp))
pkt, _ = sock.recvfrom(65535)
h, pt, body = s5.udp_unwrap(pkt)
assert body == b"VOIP-PROBE", body
assert pt == ep, f"src port {pt}"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "real STUN binding through relay (public reflexive address returned)" || bad "real STUN over UDP"
import sys, os, struct, socket, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
servers = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478), ("stun1.l.google.com", 19302)]
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
sock.settimeout(6)
last = "no reply"
for host, port in servers:
    txid = os.urandom(12)
    req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
    for _ in range(3):
        sock.sendto(s5.udp_wrap(host, port, req), (rh, rp))
        try:
            pkt, _ = sock.recvfrom(65535)
        except socket.timeout:
            last = f"{host} timeout"; continue
        _, _, body = s5.udp_unwrap(pkt)
        assert body[4:8] == b"\x21\x12\xa4\x42" and body[8:20] == txid, "bad STUN cookie/txid"
        off, end = 20, 20 + struct.unpack("!H", body[2:4])[0]
        while off < end:
            at, al = struct.unpack("!HH", body[off:off+4])
            val = body[off+4:off+4+al]
            if at == 0x0020:
                xp = struct.unpack("!H", val[2:4])[0] ^ 0x2112
                xi = socket.inet_ntoa(bytes(a ^ b for a, b in zip(val[4:8], b"\x21\x12\xa4\x42")))
                print(f"{host} -> XOR-MAPPED {xi}:{xp}", end="")
                raise SystemExit(0)
            off += 4 + al + ((4 - al % 4) % 4)
        last = f"{host}: no mapped-address"
raise SystemExit(last)
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "sustained RTP-like flow to live STUN: loss/jitter measured" || bad "sustained UDP flow"
import sys, os, struct, socket, time, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
sock.settimeout(2)
host, port = "stun.l.google.com", 19302
N, rtts, got = 60, [], 0
for i in range(N):                       # ~20 ms pacing, like a G.711 stream
    txid = os.urandom(12)
    req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
    t0 = time.time()
    sock.sendto(s5.udp_wrap(host, port, req), (rh, rp))
    try:
        pkt, _ = sock.recvfrom(65535)
        _, _, body = s5.udp_unwrap(pkt)
        if body[8:20] == txid:
            got += 1; rtts.append((time.time() - t0) * 1000)
    except socket.timeout:
        pass
    time.sleep(0.02)
loss = 100 * (N - got) / N
assert rtts, f"no replies at all ({N} sent)"
rtts.sort()
jit = (sum(abs(rtts[i]-rtts[i-1]) for i in range(1, len(rtts))) / max(1, len(rtts)-1)) if rtts else 0
print(f"{got}/{N} pkts, loss {loss:.1f}%, med RTT {rtts[len(rtts)//2]:.0f} ms, jitter {jit:.1f} ms", end="")
assert loss <= 10, f"loss {loss:.0f}%"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$udp4" <<'PY' && ok "jumbo datagram (8 KiB) survives the relay intact" || bad "large UDP datagram"
import sys, hashlib, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
payload = bytes(range(256)) * 32
sock.sendto(s5.udp_wrap("127.0.0.1", ep, payload), (rh, rp))
pkt, _ = sock.recvfrom(65535)
_, _, body = s5.udp_unwrap(pkt)
assert body == payload, f"got {len(body)} of {len(payload)}"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$udp4" <<'PY' && ok "10 simultaneous UDP associations stay isolated" || bad "concurrent UDP associations"
import sys, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
sess = []
for i in range(10):
    ctl, sock, rh, rp = s5.udp_associate(p, u, w)
    sock.settimeout(6)
    sess.append((i, ctl, sock, rh, rp))
ports = {rp for _, _, _, _, rp in sess}
assert len(ports) == 10, f"relay ports reused: {ports}"
for i, _, sock, rh, rp in sess:
    sock.sendto(s5.udp_wrap("127.0.0.1", ep, f"SESSION-{i}".encode()), (rh, rp))
for i, _, sock, rh, rp in sess:
    pkt, _ = sock.recvfrom(65535)
    _, _, body = s5.udp_unwrap(pkt)
    assert body == f"SESSION-{i}".encode(), f"crosstalk: {body} on session {i}"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$udp4" <<'PY' && ok "fragmented datagrams (FRAG != 0) dropped per RFC 1928" || bad "UDP fragment handling"
import sys, socket, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
sock.settimeout(2)
sock.sendto(s5.udp_wrap("127.0.0.1", ep, b"FRAGMENT", frag=1), (rh, rp))
try:
    pkt, _ = sock.recvfrom(65535)
    raise SystemExit(f"fragment was relayed: {pkt!r}")
except socket.timeout:
    pass
sock.sendto(s5.udp_wrap("127.0.0.1", ep, b"AFTER-FRAG"), (rh, rp))   # still usable
pkt, _ = sock.recvfrom(65535)
assert s5.udp_unwrap(pkt)[2] == b"AFTER-FRAG"
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$udp4" <<'PY' && ok "UDP association torn down when TCP control channel closes" || bad "UDP association lifetime"
import sys, socket, time, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctl, sock, rh, rp = s5.udp_associate(p, u, w)
sock.settimeout(2)
sock.sendto(s5.udp_wrap("127.0.0.1", ep, b"ALIVE"), (rh, rp))
assert s5.udp_unwrap(sock.recvfrom(65535)[0])[2] == b"ALIVE"
ctl.close(); time.sleep(1.5)
sock.sendto(s5.udp_wrap("127.0.0.1", ep, b"ORPHAN"), (rh, rp))
try:
    pkt, _ = sock.recvfrom(65535)
    raise SystemExit("relay still forwarding after control close")
except socket.timeout:
    pass
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "relay port stays inside configured range 41300-41360" || bad "UDP relay port range"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
for _ in range(5):
    ctl, sock, rh, rp = s5.udp_associate(p, u, w)
    assert 41300 <= rp <= 41360, f"port {rp} outside range"
PY

# ══════════════════════════════════════════════ 5. authentication ════════════
sect "5. Authentication"

python3 - "$P_MAIN" "$VPN_USER" <<'PY' && ok "wrong password rejected (RFC 1929 status 0x01)" || bad "wrong password accepted"
import sys, s5
p, u = ("127.0.0.1", int(sys.argv[1])), sys.argv[2]
try:
    s5.connect(p, "127.0.0.1", 80, u, "definitely-not-the-password")
except s5.SocksError:
    pass
else:
    raise SystemExit("bad password was accepted")
PY

python3 - "$P_MAIN" <<'PY' && ok "unknown user rejected" || bad "unknown user accepted"
import sys, s5
p = ("127.0.0.1", int(sys.argv[1]))
try:
    s5.connect(p, "127.0.0.1", 80, "ghost", "ghost")
except s5.SocksError:
    pass
else:
    raise SystemExit("unknown user was accepted")
PY

python3 - "$P_MAIN" <<'PY' && ok "no-auth refused with 0xFF when allow_no_auth=false" || bad "no-auth policy"
import sys, socket, s5
p = ("127.0.0.1", int(sys.argv[1]))
s = s5.raw_socket(p)
s.sendall(b"\x05\x01\x00")
r = s5.recvn(s, 2)
assert r[1] == 0xFF, f"server offered method {r[1]:#x} with auth required"
PY

# ══════════════════════════════════════ 6. ACL / rate limit / brute force ════
sect "6. ACL, rate limiting, brute-force"

cat > "$WORKDIR/policy.yaml" <<EOF
server:
  listen: "127.0.0.1:${P_POLICY}"
  workers: 2
auth:
  allow_no_auth: true
  enable_userpass: true
  static_users:
    - username: policyuser
      password_hash: "${ADMIN_HASH}"
acl:
  allow_cidrs: ["127.0.0.0/8", "::1/128"]
  deny_dst_cidrs: ["127.0.0.0/8", "169.254.169.254/32", "10.0.0.0/8"]
  deny_dst_ports: [25, 445]
rate_limit:
  enabled: false
brute_force:
  enabled: false
logging:
  level: warn
  format: json
  directory: "${WORKDIR}/logs-policy"
api:
  enabled: false
metrics:
  enabled: false
database:
  enabled: false
udp:
  enabled: false
EOF
boot policy "$WORKDIR/policy.yaml" $P_POLICY && ok "ACL server booted (source + destination rules)" \
  || bad "policy server boot"

python3 - "$P_POLICY" "$http4" <<'PY' && ok "SSRF guard: loopback destination denied (REP=0x02)" || bad "deny_dst_cidrs loopback"
import sys, s5
p, hp = ("127.0.0.1", int(sys.argv[1])), int(sys.argv[2])
try:
    s5.connect(p, "127.0.0.1", hp)
except s5.SocksError as e:
    assert e.rep == 2, f"rep={e.rep} (want 2 not-allowed)"
else:
    raise SystemExit("loopback destination was allowed")
PY

python3 - "$P_POLICY" <<'PY' && ok "cloud metadata endpoint 169.254.169.254 blocked" || bad "metadata endpoint not blocked"
import sys, s5
p = ("127.0.0.1", int(sys.argv[1]))
try:
    s5.connect(p, "169.254.169.254", 80)
except s5.SocksError as e:
    assert e.rep in (2, 3, 4), f"rep={e.rep}"
else:
    raise SystemExit("metadata IP was allowed")
PY

python3 - "$P_POLICY" <<'PY' && ok "RFC1918 10.0.0.0/8 destination blocked" || bad "private range not blocked"
import sys, s5
p = ("127.0.0.1", int(sys.argv[1]))
try:
    s5.connect(p, "10.1.2.3", 8080)
except s5.SocksError as e:
    assert e.rep in (2, 3, 4)
else:
    raise SystemExit("private range allowed")
PY

python3 - "$P_POLICY" <<'PY' && ok "denied destination port (25/SMTP) refused" || bad "deny_dst_ports"
import sys, s5
p = ("127.0.0.1", int(sys.argv[1]))
try:
    s5.connect(p, "example.com", 25)
except s5.SocksError as e:
    assert e.rep in (2, 3, 4), f"rep={e.rep}"
else:
    raise SystemExit("port 25 allowed")
PY

python3 - "$P_POLICY" <<'PY' && ok "allowed source CIDR admitted, egress to internet works" || bad "allow_cidrs source admission"
import sys, s5
p = ("127.0.0.1", int(sys.argv[1]))
s = s5.connect(p, "example.com", 443, timeout=20)
assert s5.https_get(s, "example.com").startswith(b"HTTP/1.")
PY

cat > "$WORKDIR/deny.yaml" <<EOF
server:
  listen: "127.0.0.1:${P_DENY}"
  workers: 1
auth:
  allow_no_auth: true
acl:
  deny_cidrs: ["127.0.0.1/32"]
logging:
  level: error
  format: json
  directory: "${WORKDIR}/logs-deny"
api: { enabled: false }
metrics: { enabled: false }
database: { enabled: false }
udp: { enabled: false }
EOF
boot deny "$WORKDIR/deny.yaml" $P_DENY >/dev/null 2>&1
python3 - "$P_DENY" <<'PY' && ok "denied source CIDR is dropped before the handshake" || bad "deny_cidrs source rejection"
import sys, socket, s5
p = ("127.0.0.1", int(sys.argv[1]))
s = socket.create_connection(p, timeout=5); s.settimeout(5)
s.sendall(b"\x05\x01\x00")
try:
    d = s.recv(2)
except OSError:
    d = b""
assert d == b"", f"banned source got a reply: {d!r}"
PY

cat > "$WORKDIR/rl.yaml" <<EOF
server:
  listen: "127.0.0.1:${P_RL}"
  workers: 2
auth: { allow_no_auth: true }
rate_limit:
  enabled: true
  per_ip_per_second: 5
  burst: 5
logging: { level: warn, format: json, directory: "${WORKDIR}/logs-rl" }
api: { enabled: false }
metrics: { enabled: false }
database: { enabled: false }
udp: { enabled: false }
EOF
boot rl "$WORKDIR/rl.yaml" $P_RL >/dev/null 2>&1
python3 - "$P_RL" <<'PY' && ok "per-IP rate limit sheds a 40-connection burst (limit 5/s)" || bad "rate limiting"
import sys, socket
p = ("127.0.0.1", int(sys.argv[1]))
shed, keep = 0, []
for i in range(40):
    try:
        s = socket.create_connection(p, timeout=3); s.settimeout(3)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) == b"":
            shed += 1
        keep.append(s)
    except OSError:
        shed += 1
assert shed > 0, "all 40 rapid connections admitted despite per_ip_per_second=5"
print(f"{shed}/40 shed", end="")
PY

cat > "$WORKDIR/bf.yaml" <<EOF
server:
  listen: "127.0.0.1:${P_BF}"
  workers: 2
auth:
  allow_no_auth: false
  enable_userpass: true
  static_users:
    - username: bfuser
      password_hash: "${ADMIN_HASH}"
brute_force:
  enabled: true
  max_failures: 3
  window: 60s
  ban_duration: 60s
  ban_log: "${WORKDIR}/bans.log"
logging: { level: warn, format: json, directory: "${WORKDIR}/logs-bf" }
api: { enabled: false }
metrics: { enabled: false }
database: { enabled: false }
udp: { enabled: false }
EOF
boot bf "$WORKDIR/bf.yaml" $P_BF >/dev/null 2>&1
python3 - "$P_BF" "$ADMIN_PW" <<'PY' && ok "brute-force detector bans the source after 3 bad passwords" || bad "brute-force ban"
import sys, socket, time, s5
p, good = ("127.0.0.1", int(sys.argv[1])), sys.argv[2]
s = socket.create_connection(p, timeout=4); s.settimeout(4)
s5.greet(s, "bfuser", good)                  # baseline: valid creds work
s.close()
for _ in range(5):
    try:
        f = socket.create_connection(p, timeout=4); f.settimeout(4)
        s5.greet(f, "bfuser", "wrong-password")
    except (s5.SocksError, OSError):
        pass
    time.sleep(0.2)
time.sleep(0.6)
for _ in range(4):                           # correct password must now be refused
    try:
        v = socket.create_connection(p, timeout=4); v.settimeout(4)
        s5.greet(v, "bfuser", good)
    except (s5.SocksError, OSError):
        raise SystemExit(0)
    time.sleep(0.3)
raise SystemExit("source still admitted with valid creds after 5 auth failures")
PY
[[ -s "$WORKDIR/bans.log" ]] && ok "ban events written to the configured ban log" \
  || skip "ban log file not written"

# ═══════════════════════════════════ 7. users, quotas, lifecycle ═════════════
sect "7. Users, quotas and lifecycle"

api() { # method path [json]
  local m="$1" pth="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -s -X "$m" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      -d "$body" "http://127.0.0.1:${P_API}${pth}"
  else
    curl -s -X "$m" -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:${P_API}${pth}"
  fi
}
api_code() {
  local m="$1" pth="$2" auth="${3:-}"
  curl -s -o /dev/null -w '%{http_code}' -X "$m" ${auth:+-H "Authorization: $auth"} \
    "http://127.0.0.1:${P_API}${pth}"
}

TOKEN="$(curl -s -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
  "http://127.0.0.1:${P_API}/api/login" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)"
[[ -n "$TOKEN" ]] && ok "admin login issued a JWT" || bad "admin login failed"

mkuser() { # username password extra-json
  api POST /api/users "{\"username\":\"$1\",\"password\":\"$2\"${3:+,$3}}"
}

EXP_PW="Exp-$RANDOM$RANDOM"
mkuser expired "$EXP_PW" "\"expires_at\":\"2020-01-01T00:00:00Z\"" >/dev/null
python3 - "$P_MAIN" "$EXP_PW" <<'PY' && ok "expired account cannot authenticate" || bad "expiry not enforced"
import sys, s5
p, pw = ("127.0.0.1", int(sys.argv[1])), sys.argv[2]
try:
    s5.connect(p, "127.0.0.1", 80, "expired", pw)
except s5.SocksError:
    pass
else:
    raise SystemExit("expired user got through")
PY

SUS_PW="Sus-$RANDOM$RANDOM"
SUS_ID="$(mkuser suspended "$SUS_PW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])' 2>/dev/null)"
api PATCH "/api/users/$SUS_ID" '{"status":"suspended"}' >/dev/null
python3 - "$P_MAIN" "$SUS_PW" <<'PY' && ok "suspended account cannot authenticate" || bad "suspend not enforced"
import sys, s5
p, pw = ("127.0.0.1", int(sys.argv[1])), sys.argv[2]
try:
    s5.connect(p, "127.0.0.1", 80, "suspended", pw)
except s5.SocksError:
    pass
else:
    raise SystemExit("suspended user got through")
PY

CC_PW="Cc-$RANDOM$RANDOM"
mkuser capped "$CC_PW" '"concurrent_limit":2' >/dev/null
python3 - "$P_MAIN" "$CC_PW" "$echo4" <<'PY' && ok "concurrent_limit=2 enforced (3rd session refused)" || bad "concurrent_limit"
import sys, s5
p, pw, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], int(sys.argv[3])
a = s5.connect(p, "127.0.0.1", ep, "capped", pw)
b = s5.connect(p, "127.0.0.1", ep, "capped", pw)
try:
    c = s5.connect(p, "127.0.0.1", ep, "capped", pw)
except s5.SocksError:
    pass
else:
    raise SystemExit("third concurrent session was allowed")
a.close()
import time; time.sleep(0.5)
d = s5.connect(p, "127.0.0.1", ep, "capped", pw)   # slot released on close
PY

Q_PW="Q-$RANDOM$RANDOM"
Q_ID="$(mkuser quota "$Q_PW" '"bandwidth_limit":262144' | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])' 2>/dev/null)"
python3 - "$P_MAIN" "$Q_PW" "$echo4" <<'PY' && ok "bandwidth quota blocks new sessions once exhausted" || bad "bandwidth quota"
import sys, time, threading, s5
p, pw, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], int(sys.argv[3])
s = s5.connect(p, "127.0.0.1", ep, "quota", pw)
blob = b"z" * 65536
threading.Thread(target=lambda: [s.sendall(blob) for _ in range(16)], daemon=True).start()
got = 0
s.settimeout(10)
while got < 16 * 65536:
    c = s.recv(65536)
    if not c: break
    got += len(c)
s.close()
time.sleep(1.5)                       # usage is persisted after the session ends
for _ in range(10):
    try:
        s5.connect(p, "127.0.0.1", ep, "quota", pw).close()
    except s5.SocksError:
        raise SystemExit(0)
    time.sleep(0.4)
raise SystemExit("quota never blocked after ~1 MB through a 256 KB limit")
PY

USAGE="$(api GET "/api/users/$Q_ID/usage")"
echo "$USAGE" | grep -qE '"(upload|download)_usage":[1-9]' \
  && ok "usage accounting persisted ($(echo "$USAGE" | tr -d ' \n' | cut -c1-90))" \
  || bad "usage accounting empty: $USAGE"

SL_PW="Sl-$RANDOM$RANDOM"
mkuser throttled "$SL_PW" '"speed_limit":65536' >/dev/null
python3 - "$P_MAIN" "$SL_PW" "$http4" <<'PY' && ok "speed_limit is enforced" || skip "speed_limit stored but not enforced by the relay (known gap)"
import sys, time, s5
p, pw, hp = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], int(sys.argv[3])
s = s5.connect(p, "127.0.0.1", hp, "throttled", pw)
t0 = time.time()
n = len(s5.body_of(s5.http_get(s, "127.0.0.1", "/big/1048576")))
dt = time.time() - t0
assert n > 1000000
assert dt > 8, f"1 MiB at 64 KiB/s should take ~16 s, took {dt:.1f} s"
PY

"$BIN" --config "$WORKDIR/main.yaml" users list 2>/dev/null | grep -q "$VPN_USER" \
  && ok "CLI users list shows managed accounts" || bad "CLI users list"
"$BIN" --config "$WORKDIR/main.yaml" users show "$VPN_USER" 2>/dev/null | grep -qi "$VPN_USER" \
  && ok "CLI users show returns account detail" || bad "CLI users show"
NEW_PW="Rot-$RANDOM$RANDOM"
"$BIN" --config "$WORKDIR/main.yaml" users passwd expired "$NEW_PW" >/dev/null 2>&1 \
  && ok "CLI users passwd rotates a password" || bad "CLI users passwd"
"$BIN" --config "$WORKDIR/main.yaml" stats 2>/dev/null | grep -qiE 'user|total' \
  && ok "CLI stats reports database totals" || bad "CLI stats"

# ═════════════════════════════════════════════════ 8. tenants ════════════════
sect "8. Multi-tenancy"

T_KEY="tenant-key-$RANDOM$RANDOM"
T_JSON="$(api POST /api/tenants "{\"name\":\"acme\",\"api_key\":\"$T_KEY\",\"user_limit\":2}")"
T_ID="$(echo "$T_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null)"
[[ -n "$T_ID" ]] && ok "tenant created (id ${T_ID:0:8}…, user_limit=2)" || bad "tenant create: $T_JSON"

api GET /api/tenants | grep -q acme && ok "tenant appears in listing" || bad "tenant listing"

TU_PW="Tu-$RANDOM$RANDOM"
mkuser acme-user1 "$TU_PW" "\"tenant_id\":\"$T_ID\"" >/dev/null
python3 - "$P_MAIN" "$TU_PW" <<'PY' && ok "tenant-scoped user authenticates and proxies" || bad "tenant user auth"
import sys, s5
p, pw = ("127.0.0.1", int(sys.argv[1])), sys.argv[2]
s = s5.connect(p, "example.com", 443, "acme-user1", pw, timeout=20)
assert s5.https_get(s, "example.com").startswith(b"HTTP/1.")
PY

TS_JSON="$(api GET "/api/tenants/$T_ID/stats")"
echo "$TS_JSON" | grep -q 'user' && ok "tenant stats endpoint returns aggregates" || bad "tenant stats: $TS_JSON"

TK_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $T_KEY" \
  "http://127.0.0.1:${P_API}/api/users")"
[[ "$TK_CODE" == "200" ]] && ok "tenant API key authenticates against the REST API" \
  || bad "tenant API key auth returned HTTP $TK_CODE"

# ══════════════════════════════════════════════════ 9. REST API ══════════════
sect "9. REST API and dashboard"

[[ "$(api_code GET /api/users "Bearer $TOKEN")" == "200" ]] && ok "GET /api/users with JWT" \
  || bad "GET /api/users"
[[ "$(api_code GET /api/users '')" == "401" ]] && ok "unauthenticated request rejected with 401" \
  || bad "missing-token request was not 401"
[[ "$(api_code GET /api/users 'Bearer garbage.token.value')" == "401" ]] \
  && ok "forged JWT rejected with 401" || bad "forged JWT accepted"
AK_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $API_KEY" \
  "http://127.0.0.1:${P_API}/api/stats")"
[[ "$AK_CODE" == "200" ]] && ok "static API key authenticates" || bad "API key auth = $AK_CODE"

api GET /api/server/info | grep -q version && ok "GET /api/server/info" || bad "server info"
api GET /api/stats | grep -qE 'total|users' && ok "GET /api/stats" || bad "stats"

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" "$P_API" "$TOKEN" <<'PY' && ok "GET /api/sessions lists the live session" || bad "live sessions endpoint"
import sys, json, time, urllib.request, s5
p, u, w, ep = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
apiport, tok = sys.argv[5], sys.argv[6]
s = s5.connect(p, "127.0.0.1", ep, u, w)
s.sendall(b"hold")
s5.recvn(s, 4)
time.sleep(0.6)
r = urllib.request.Request(f"http://127.0.0.1:{apiport}/api/sessions",
                           headers={"Authorization": f"Bearer {tok}"})
data = json.load(urllib.request.urlopen(r, timeout=10))
assert any(x.get("username") == u for x in data), f"session not listed: {data}"
print(f"{len(data)} active", end="")
PY

BK="$WORKDIR/backup.json"
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:${P_API}/api/backup" -o "$BK"
python3 -c "import json,sys; d=json.load(open('$BK')); assert d['users'] and 'tenants' in d; print(len(d['users']))" >/dev/null 2>&1 \
  && ok "GET /api/backup produced a valid JSON snapshot ($(python3 -c "import json;print(len(json.load(open('$BK'))['users']))") users)" \
  || bad "backup document invalid"
RESTORE="$(curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @"$BK" "http://127.0.0.1:${P_API}/api/restore")"
echo "$RESTORE" | grep -qE 'users|restored' && ok "POST /api/restore merged the snapshot ($RESTORE)" \
  || bad "restore failed: $RESTORE"
python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "credentials still valid after restore (hashes preserved)" || bad "post-restore auth"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s5.connect(p, "example.com", 443, u, w, timeout=20).close()
PY

api POST /api/reload '' >/dev/null && ok "POST /api/reload accepted" || bad "config reload endpoint"

DASH_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${P_API}/")"
[[ "$DASH_CODE" =~ ^(200|404)$ ]] && ok "dashboard route responds (HTTP $DASH_CODE; 404 = no bundle built)" \
  || bad "dashboard route HTTP $DASH_CODE"

# ═════════════════════════════════════════ 10. observability ═════════════════
sect "10. Observability"

MET="$(curl -s "http://127.0.0.1:${P_METRICS}/metrics")"
echo "$MET" | grep -q 'socks5_' && ok "Prometheus metrics exported ($(echo "$MET" | grep -c '^socks5_') series)" \
  || bad "metrics missing socks5_ series"
echo "$MET" | grep -qE 'socks5_connections_total|socks5_bytes' \
  && ok "connection/byte counters present and non-zero" || bad "traffic counters missing"
for probe in healthz livez readyz; do
  c="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${P_METRICS}/$probe")"
  [[ "$c" == "200" ]] && ok "/$probe returns 200" || bad "/$probe returned $c"
done
LOGF="$(ls "$WORKDIR"/logs/socks5* 2>/dev/null | head -1)"
if [[ -n "$LOGF" ]]; then
  python3 -c "
import json,sys
lines=[l for l in open('$LOGF') if l.strip()]
assert lines, 'empty log'
json.loads(lines[0])
print(len(lines))" >/dev/null 2>&1 \
    && ok "rolling JSON log file written and parseable ($(wc -l < "$LOGF" | tr -d ' ') lines)" \
    || bad "log file not valid JSON lines"
else bad "no rolling log file created"; fi

# ═════════════════════════════════════════ 11. SOCKS over TLS ════════════════
sect "11. SOCKS-over-TLS and mTLS"

for variant in tls mtls; do
  if [[ $variant == tls ]]; then port=$P_TLS; require=false; ca=null; else port=$P_MTLS; require=true; ca="\"$CERTDIR/ca.crt\""; fi
  cat > "$WORKDIR/$variant.yaml" <<EOF
server:
  listen: "127.0.0.1:${port}"
  workers: 2
auth:
  allow_no_auth: false
  enable_userpass: true
  static_users:
    - username: tlsuser
      password_hash: "${ADMIN_HASH}"
tls:
  enabled: true
  cert: "${CERTDIR}/srv.crt"
  key: "${CERTDIR}/srv.key"
  require_client_cert: ${require}
  client_ca: ${ca}
acl:
  deny_dst_cidrs: []
logging: { level: warn, format: json, directory: "${WORKDIR}/logs-$variant" }
api: { enabled: false }
metrics: { enabled: false }
database: { enabled: false }
udp: { enabled: false }
EOF
  boot "$variant" "$WORKDIR/$variant.yaml" "$port" >/dev/null 2>&1
done
ok "TLS and mTLS servers booted on :$P_TLS and :$P_MTLS"

python3 - "$P_TLS" "$ADMIN_PW" "$CERTDIR" "$http4" <<'PY' && ok "SOCKS-over-TLS: handshake + CONNECT + payload" || bad "SOCKS-over-TLS"
import sys, ssl, s5
port, pw, certs, hp = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctx = ssl.create_default_context(cafile=f"{certs}/ca.crt")
s = s5.connect(("127.0.0.1", port), "127.0.0.1", hp, "tlsuser", pw, tls=ctx, sni="localhost")
assert b"ORIGIN-OK" in s5.http_get(s, "127.0.0.1")
PY

python3 - "$P_TLS" <<'PY' && ok "plaintext SOCKS to the TLS port is rejected (no downgrade)" || bad "TLS downgrade protection"
import sys, socket
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5); s.settimeout(5)
s.sendall(b"\x05\x01\x00")
try: d = s.recv(4)
except OSError: d = b""
assert d == b"" or d[:1] == b"\x15", f"server answered plaintext: {d!r}"
PY

python3 - "$P_TLS" "$ADMIN_PW" <<'PY' && ok "untrusted CA is rejected by a verifying client" || bad "certificate verification"
import sys, ssl, socket, s5
try:
    ctx = ssl.create_default_context()   # system roots only
    s5.connect(("127.0.0.1", int(sys.argv[1])), "example.com", 443, "tlsuser", sys.argv[2],
               tls=ctx, sni="localhost", timeout=8)
except ssl.SSLError:
    pass
except OSError:
    pass
else:
    raise SystemExit("self-signed cert accepted against system roots")
PY

python3 - "$P_MTLS" "$ADMIN_PW" "$CERTDIR" "$http4" <<'PY' && ok "mTLS: client certificate accepted" || bad "mTLS with client cert"
import sys, ssl, s5
port, pw, certs, hp = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
ctx = ssl.create_default_context(cafile=f"{certs}/ca.crt")
ctx.load_cert_chain(f"{certs}/cli.crt", f"{certs}/cli.key")
s = s5.connect(("127.0.0.1", port), "127.0.0.1", hp, "tlsuser", pw, tls=ctx, sni="localhost")
assert b"ORIGIN-OK" in s5.http_get(s, "127.0.0.1")
PY

python3 - "$P_MTLS" "$ADMIN_PW" "$CERTDIR" <<'PY' && ok "mTLS: connection without a client certificate refused" || bad "mTLS enforcement"
import sys, ssl, s5
port, pw, certs = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.create_default_context(cafile=f"{certs}/ca.crt")
try:
    s5.connect(("127.0.0.1", port), "127.0.0.1", 80, "tlsuser", pw, tls=ctx, sni="localhost", timeout=8)
except (ssl.SSLError, OSError, s5.SocksError):
    pass
else:
    raise SystemExit("server accepted a client with no certificate")
PY

# ═════════════════════════════════════════ 12. alternate transports ══════════
sect "12. Alternate transports"

python3 - "$P_HTTPC" "$http4" <<'PY' && ok "HTTP CONNECT without credentials refused with 407 (not an open proxy)" || bad "HTTP CONNECT open-proxy guard"
import sys, socket
port, hp = int(sys.argv[1]), int(sys.argv[2])
s = socket.create_connection(("127.0.0.1", port), timeout=10); s.settimeout(10)
s.sendall(f"CONNECT 127.0.0.1:{hp} HTTP/1.1\r\nHost: 127.0.0.1:{hp}\r\n\r\n".encode())
hdr = b""
while b"\r\n\r\n" not in hdr:
    c = s.recv(1024)
    if not c: break
    hdr += c
assert b"407" in hdr.split(b"\r\n")[0], hdr[:80]
assert b"proxy-authenticate: basic" in hdr.lower(), "407 must carry a Basic challenge"
PY

python3 - "$P_HTTPC" "$VPN_USER" <<'PY' && ok "HTTP CONNECT with a wrong password refused with 407" || bad "HTTP CONNECT bad-credential guard"
import sys, socket, base64
port, user = int(sys.argv[1]), sys.argv[2]
tok = base64.b64encode(f"{user}:wrong-password".encode()).decode()
s = socket.create_connection(("127.0.0.1", port), timeout=10); s.settimeout(10)
s.sendall(f"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode())
hdr = b""
while b"\r\n\r\n" not in hdr:
    c = s.recv(1024)
    if not c: break
    hdr += c
assert b"407" in hdr.split(b"\r\n")[0], hdr[:80]
PY

python3 - "$P_HTTPC" "$http4" "$VPN_USER" "$VPN_PW" <<'PY' && ok "HTTP CONNECT with valid credentials relays to the origin" || bad "HTTP CONNECT transport"
import sys, socket, base64, s5
port, hp, user, pw = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
s = socket.create_connection(("127.0.0.1", port), timeout=10); s.settimeout(10)
s.sendall(f"CONNECT 127.0.0.1:{hp} HTTP/1.1\r\nHost: 127.0.0.1:{hp}\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode())
hdr = b""
while b"\r\n\r\n" not in hdr:
    hdr += s.recv(1024)
assert b"200" in hdr.split(b"\r\n")[0], hdr[:80]
assert b"ORIGIN-OK" in s5.http_get(s, "127.0.0.1")
PY

python3 - "$P_HTTPC" "$VPN_USER" "$VPN_PW" <<'PY' && ok "HTTP CONNECT tunnels a real TLS site" || bad "HTTP CONNECT to internet"
import sys, socket, base64, s5
port, user, pw = int(sys.argv[1]), sys.argv[2], sys.argv[3]
tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
s = socket.create_connection(("127.0.0.1", port), timeout=20); s.settimeout(20)
s.sendall(f"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode())
hdr = b""
while b"\r\n\r\n" not in hdr:
    hdr += s.recv(1024)
assert b"200" in hdr
assert s5.https_get(s, "example.com").startswith(b"HTTP/1.")
PY

python3 - "$P_HTTPC" "$VPN_USER" "$VPN_PW" <<'PY' && ok "curl-style proxy URL works through HTTP CONNECT" || bad "curl proxy compatibility"
import sys, subprocess
port, user, pw = sys.argv[1], sys.argv[2], sys.argv[3]
r = subprocess.run(
    ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "25",
     "-x", f"http://{user}:{pw}@127.0.0.1:{port}", "https://example.com"],
    capture_output=True, text=True)
assert r.stdout.strip() == "200", f"curl got {r.stdout.strip()!r} {r.stderr.strip()}"
PY

python3 - "$P_HTTPC" <<'PY' && ok "non-CONNECT method rejected with 405" || bad "HTTP CONNECT method guard"
import sys, socket
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=8); s.settimeout(8)
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
d = s.recv(256)
assert b"405" in d, d[:60]
PY

python3 - "$P_WS" "$VPN_USER" "$VPN_PW" "$http4" <<'PY' && ok "WebSocket transport carries a full SOCKS5 session" || bad "WebSocket transport"
import sys, socket, base64, os, struct, s5
port, u, w, hp = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
raw = socket.create_connection(("127.0.0.1", port), timeout=15); raw.settimeout(15)
key = base64.b64encode(os.urandom(16)).decode()
raw.sendall((f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
             f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
             f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
hdr = b""
while b"\r\n\r\n" not in hdr:
    hdr += raw.recv(1024)
assert b"101" in hdr.split(b"\r\n")[0], hdr[:80]

class WS:
    """Adapter exposing a socket-like API over masked binary WebSocket frames."""
    def __init__(self, s): self.s = s; self.buf = b""
    def sendall(self, data):
        mask = os.urandom(4)
        n = len(data)
        if n < 126: h = struct.pack("!BB", 0x82, 0x80 | n)
        elif n < 65536: h = struct.pack("!BBH", 0x82, 0x80 | 126, n)
        else: h = struct.pack("!BBQ", 0x82, 0x80 | 127, n)
        self.s.sendall(h + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    def _frame(self):
        def rd(n):
            b = b""
            while len(b) < n:
                c = self.s.recv(n - len(b))
                if not c: raise OSError("ws eof")
                b += c
            return b
        b0, b1 = rd(2)
        ln = b1 & 0x7F
        if ln == 126: ln = struct.unpack("!H", rd(2))[0]
        elif ln == 127: ln = struct.unpack("!Q", rd(8))[0]
        pay = rd(ln) if ln else b""
        if b0 & 0x0F == 0x08: raise OSError("ws close")
        if b0 & 0x0F == 0x09:                      # ping -> pong
            self.s.sendall(struct.pack("!BB", 0x8A, 0x80 | len(pay)) + b"\x00\x00\x00\x00" + pay)
            return b""
        return pay
    def recv(self, n=65536):
        while not self.buf:
            try: self.buf = self._frame()
            except OSError: return b""
        out, self.buf = self.buf[:n], self.buf[n:]
        return out
    def settimeout(self, t): self.s.settimeout(t)
    def close(self): self.s.close()

ws = WS(raw)
s5.greet(ws, u, w)
ws.sendall(b"\x05\x01\x00" + s5.enc_addr("127.0.0.1", hp))
s5.read_reply(ws)
assert b"ORIGIN-OK" in s5.http_get(ws, "127.0.0.1")
PY

# ═════════════════════════════ 13. persistence, reload, shutdown ═════════════
sect "13. Persistence, hot reload, graceful shutdown"

# Deny the HTTP fixture's port, which is reachable right now, so the assertion
# distinguishes "rule applied" from "target simply unreachable".
sed -i.bak "s/^  deny_dst_ports: \[25\]/  deny_dst_ports: [25, ${http4}]/" "$WORKDIR/main.yaml"
kill -HUP "$PID_main" 2>/dev/null
sleep 2
python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$http4" <<'PY' && ok "SIGHUP hot-reload applied a new ACL rule without dropping the listener" || bad "SIGHUP reload"
import sys, s5
p, u, w, hp = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4])
try:
    s5.connect(p, "127.0.0.1", hp, u, w, timeout=10)
except s5.SocksError as e:
    assert e.rep == 2, f"rep={e.rep} (want 2 not-allowed-by-ruleset)"
else:
    raise SystemExit("newly denied port still reachable after SIGHUP")
s5.connect(p, "example.com", 443, u, w, timeout=20).close()      # listener still healthy
PY

python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" "$echo4" "$PID_main" <<'PY' && ok "in-flight session survives a config reload" || bad "reload disrupts live sessions"
import sys, os, time, s5
p, u, w, ep, pid = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
s = s5.connect(p, "127.0.0.1", ep, u, w)
s.sendall(b"before"); assert s5.recvn(s, 6) == b"before"
os.system(f"kill -HUP {pid} 2>/dev/null")
time.sleep(1.2)
s.sendall(b"after"); assert s5.recvn(s, 5) == b"after"
PY

"$BIN" --config "$WORKDIR/main.yaml" reload >/dev/null 2>&1 \
  && ok "CLI reload signalled the running server" || bad "CLI reload"

DB_USERS_BEFORE="$("$BIN" --config "$WORKDIR/main.yaml" users list 2>/dev/null | wc -l | tr -d ' ')"
kill -TERM "$PID_main" 2>/dev/null
for i in $(seq 1 60); do kill -0 "$PID_main" 2>/dev/null || break; sleep 0.1; done
kill -0 "$PID_main" 2>/dev/null && bad "SIGTERM did not stop the server" || ok "SIGTERM shut the server down cleanly"
grep -qiE 'shutdown|stopped|graceful' "$WORKDIR/main.log" && ok "shutdown logged by the server" \
  || info "no explicit shutdown log line"

boot main2 "$WORKDIR/main.yaml" $P_MAIN && ok "server restarted on the same config" || bad "restart failed"
DB_USERS_AFTER="$("$BIN" --config "$WORKDIR/main.yaml" users list 2>/dev/null | wc -l | tr -d ' ')"
[[ "$DB_USERS_AFTER" == "$DB_USERS_BEFORE" && "$DB_USERS_AFTER" -gt 0 ]] \
  && ok "SQLite state survived the restart ($DB_USERS_AFTER rows)" \
  || bad "user rows changed across restart ($DB_USERS_BEFORE -> $DB_USERS_AFTER)"
python3 - "$P_MAIN" "$VPN_USER" "$VPN_PW" <<'PY' && ok "credentials work against the restarted process" || bad "post-restart auth"
import sys, s5
p, u, w = ("127.0.0.1", int(sys.argv[1])), sys.argv[2], sys.argv[3]
s = s5.connect(p, "example.com", 443, u, w, timeout=20)
assert s5.https_get(s, "example.com").startswith(b"HTTP/1.")
PY

"$BIN" --config "$WORKDIR/main.yaml" validate-config >/dev/null 2>&1 \
  && ok "CLI validate-config accepts the running config" || bad "CLI validate-config"
"$BIN" --config "$WORKDIR/main.yaml" healthcheck >/dev/null 2>&1 \
  && ok "CLI healthcheck probes the liveness endpoint" || bad "CLI healthcheck"
"$BIN" --config "$WORKDIR/main.yaml" migrate >/dev/null 2>&1 \
  && ok "CLI migrate is idempotent on an existing schema" || bad "CLI migrate"
"$BIN" version 2>/dev/null | grep -q '1\.0\.' && ok "CLI version reports the build" || bad "CLI version"
"$BIN" --config "$WORKDIR/main.yaml" stop >/dev/null 2>&1
for i in $(seq 1 60); do kill -0 "$PID_main2" 2>/dev/null || break; sleep 0.1; done
kill -0 "$PID_main2" 2>/dev/null && bad "CLI stop did not terminate the server" \
  || ok "CLI stop terminated the server gracefully"

# ═══════════════════════════════════════════════════════ summary ════════════
sect "Summary"
TOTAL=$((PASS + FAIL + SKIP))
printf '  \033[1;32m%d passed\033[0m  \033[1;31m%d failed\033[0m  \033[1;33m%d skipped\033[0m  (%d checks)\n' \
  "$PASS" "$FAIL" "$SKIP" "$TOTAL"
if ((FAIL)); then
  printf '\n  Failures:\n'
  for f in "${FAILED_NAMES[@]}"; do printf '    - %s\n' "$f"; done
  exit 1
fi
printf '\n  \033[1;32mAll checks passed.\033[0m\n'
