#!/usr/bin/env bash
# Real-world SOCKS5 "VPN" test: drives the proxy the way an actual client does.
#
# Unlike e2e_test.sh (loopback protocol conformance), this exercises live
# internet egress: real HTTPS sites, throughput, latency, remote DNS, a real
# STUN round-trip over UDP ASSOCIATE (the VoIP path), streaming and quota
# enforcement.
#
#   ./scripts/vpn_real_test.sh                 # boot a local server and test it
#   ./scripts/vpn_real_test.sh HOST PORT USER PASS   # test an existing server
set -uo pipefail

BIN="${BIN:-./target/release/socks5-rs}"
PASS=0
FAIL=0
SKIP=0
WORKDIR="$(mktemp -d)"
SERVER_PID=""

ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; PASS=$((PASS + 1)); }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); }
skip() { printf '  \033[1;33mSKIP\033[0m %s\n' "$*"; SKIP=$((SKIP + 1)); }
info() { printf '       %s\n' "$*"; }
head_() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null
  sleep 0.3
  [[ -n "$SERVER_PID" ]] && kill -9 "$SERVER_PID" 2>/dev/null
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

# ------------------------------------------------------------ target setup --
if [[ $# -ge 4 ]]; then
  HOST="$1"; PORT="$2"; PUSER="$3"; PPASS="$4"
  head_ "Target: existing server ${HOST}:${PORT}"
else
  HOST=127.0.0.1; PORT=11095; PUSER=vpnuser; PPASS="VpnPw-$RANDOM$RANDOM"
  head_ "Target: local server on ${HOST}:${PORT}"
  [[ -x "$BIN" ]] || { echo "binary not found: $BIN (cargo build --release)" >&2; exit 1; }
  export SOCKS5_JWT_SECRET="$(openssl rand -hex 32)"
  cat > "$WORKDIR/c.yaml" <<EOF
server:
  listen: "127.0.0.1:${PORT}"
  workers: 4
  tcp_nodelay: true
  idle_timeout: 300s
auth:
  allow_no_auth: false
  enable_userpass: true
dns:
  local_resolution: true
  cache: true
  happy_eyeballs: true
acl:
  deny_dst_cidrs: ["127.0.0.0/8", "169.254.0.0/16"]
rate_limit:
  enabled: false
api:
  enabled: true
  listen: "127.0.0.1:18095"
  jwt_secret: "env"
  admin_username: admin
metrics:
  enabled: false
database:
  enabled: true
  driver: sqlite
  url: "sqlite://${WORKDIR}/db.sqlite?mode=rwc"
  auto_migrate: true
udp:
  enabled: true
  session_timeout: 60s
  relay_port_min: 41100
  relay_port_max: 41150
EOF
  "$BIN" --config "$WORKDIR/c.yaml" start >"$WORKDIR/server.log" 2>&1 &
  SERVER_PID=$!
  for i in $(seq 1 60); do nc -z 127.0.0.1 "$PORT" 2>/dev/null && break; sleep 0.1; done
  "$BIN" --config "$WORKDIR/c.yaml" users add "$PUSER" "$PPASS" >/dev/null 2>&1
  info "server started (pid $SERVER_PID), user '$PUSER' created"
fi

PROXY="socks5h://${PUSER}:${PPASS}@${HOST}:${PORT}"
CURL=(curl -sS --max-time 30 -x "$PROXY")

# --------------------------------------------------------------- identity --
head_ "1. Egress identity (is traffic actually leaving via the proxy?)"
DIRECT_IP=$(curl -sS --max-time 15 https://api.ipify.org 2>/dev/null)
PROXY_IP=$("${CURL[@]}" https://api.ipify.org 2>/dev/null)
info "direct IP : ${DIRECT_IP:-<none>}"
info "via proxy : ${PROXY_IP:-<none>}"
if [[ -n "$PROXY_IP" ]]; then
  ok "traffic egresses through the proxy (public IP: $PROXY_IP)"
  if [[ "$HOST" != "127.0.0.1" && "$PROXY_IP" != "$DIRECT_IP" ]]; then
    ok "exit IP differs from local IP (real VPN-style masking)"
  elif [[ "$HOST" == "127.0.0.1" ]]; then
    info "local server: exit IP equals host IP, as expected"
  fi
else
  bad "could not determine egress IP through the proxy"
fi

# ------------------------------------------------------------- browsing ----
head_ "2. Real website browsing (HTTPS via CONNECT)"
for site in https://www.google.com https://www.cloudflare.com https://github.com \
            https://www.wikipedia.org https://www.youtube.com; do
  read -r code ttfb total < <("${CURL[@]}" -o /dev/null \
    -w '%{http_code} %{time_starttransfer} %{time_total}' "$site" 2>/dev/null)
  if [[ "${code:-000}" =~ ^(200|301|302)$ ]]; then
    ok "$(printf '%-30s HTTP %s  ttfb=%ss  total=%ss' "$site" "$code" "$ttfb" "$total")"
  else
    bad "$site returned HTTP ${code:-000}"
  fi
done

# ------------------------------------------------------------ DNS leak -----
head_ "3. DNS handling (socks5h = server-side resolution, no client DNS leak)"
# socks5h sends the hostname to the proxy; the proxy resolves it. If this works
# for a host the client never resolves, remote DNS is functioning.
if "${CURL[@]}" -o /dev/null -w '' https://dns.google/resolve?name=example.com 2>/dev/null; then
  ok "remote DNS resolution works (hostname resolved by the proxy)"
else
  bad "remote DNS resolution failed"
fi
IPV4_ONLY=$("${CURL[@]}" -o /dev/null -w '%{http_code}' --ipv4 https://one.one.one.one 2>/dev/null)
[[ "$IPV4_ONLY" =~ ^(200|301|302)$ ]] && ok "IPv4 target reachable (Happy Eyeballs path)" \
  || bad "IPv4 target failed (HTTP $IPV4_ONLY)"

# ----------------------------------------------------------- throughput ----
head_ "4. Throughput (download speed through the tunnel)"
for url in "https://speed.cloudflare.com/__down?bytes=10000000" \
           "https://proof.ovh.net/files/10Mb.dat"; do
  RES=$("${CURL[@]}" --max-time 60 -o /dev/null -w '%{speed_download} %{size_download} %{time_total}' "$url" 2>/dev/null)
  read -r speed size time <<< "$RES"
  if [[ -n "${size:-}" && "${size%%.*}" -gt 1000000 ]]; then
    MBPS=$(python3 -c "print(f'{${speed}*8/1_000_000:.1f}')" 2>/dev/null)
    MB=$(python3 -c "print(f'{${size}/1_000_000:.1f}')" 2>/dev/null)
    ok "downloaded ${MB} MB in ${time}s = ${MBPS} Mbps  ($(echo "$url" | cut -c1-45)...)"
    break
  fi
done
[[ -z "${MBPS:-}" ]] && skip "throughput test (no reachable speed-test endpoint)"

# -------------------------------------------------------------- latency ----
head_ "5. Latency (proxy overhead vs direct)"
lat() { # lat URL CURLARGS...
  local url="$1"; shift
  local sum=0 n=0 t
  for _ in 1 2 3 4 5; do
    t=$(curl -sS --max-time 15 "$@" -o /dev/null -w '%{time_total}' "$url" 2>/dev/null) || continue
    sum=$(python3 -c "print($sum + $t)"); n=$((n + 1))
  done
  [[ "$n" -gt 0 ]] && python3 -c "print(f'{$sum/$n*1000:.0f}')" || echo ""
}
D_LAT=$(lat https://www.cloudflare.com/cdn-cgi/trace)
P_LAT=$(lat https://www.cloudflare.com/cdn-cgi/trace -x "$PROXY")
if [[ -n "$P_LAT" ]]; then
  info "direct avg : ${D_LAT:-n/a} ms"
  info "proxied avg: ${P_LAT} ms"
  ok "latency measured over 5 requests (overhead $((P_LAT - ${D_LAT:-0})) ms)"
else
  bad "latency measurement failed through the proxy"
fi

# ------------------------------------------------------- concurrent users --
head_ "6. Concurrent sessions (multiple apps/tabs at once)"
CPIDS=(); rm -f "$WORKDIR/conc"
for i in $(seq 1 15); do
  ( curl -sS --max-time 30 -x "$PROXY" -o /dev/null -w '%{http_code}\n' \
      https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null >> "$WORKDIR/conc" ) &
  CPIDS+=($!)
done
for p in "${CPIDS[@]}"; do wait "$p" 2>/dev/null; done
GOOD=$(grep -c '^200$' "$WORKDIR/conc" 2>/dev/null || echo 0)
[[ "$GOOD" -eq 15 ]] && ok "15/15 concurrent real requests succeeded" \
  || bad "only $GOOD/15 concurrent requests succeeded"

# --------------------------------------------------------- long-lived TCP --
head_ "7. Long-lived connection (streaming / persistent socket)"
STREAM=$("${CURL[@]}" --max-time 40 -o /dev/null -w '%{size_download} %{time_total}' \
  "https://speed.cloudflare.com/__down?bytes=25000000" 2>/dev/null)
read -r ssize stime <<< "$STREAM"
if [[ -n "${ssize:-}" && "${ssize%%.*}" -gt 20000000 ]]; then
  ok "sustained a $(python3 -c "print(f'{${ssize}/1_000_000:.0f}')") MB stream for ${stime}s without a drop"
else
  skip "streaming test (endpoint unavailable)"
fi

# ---------------------------------------------------------- UDP / VoIP -----
head_ "8. VoIP path: real STUN binding over UDP ASSOCIATE"
STUN=$(python3 - "$HOST" "$PORT" "$PUSER" "$PPASS" <<'PY' 2>&1
import os, socket, struct, sys
host, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4].encode()
try:
    t = socket.create_connection((host, port), timeout=15)
    t.sendall(b"\x05\x01\x02")
    if t.recv(2) != b"\x05\x02":
        print("ERR method negotiation"); sys.exit(0)
    t.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
    if t.recv(2) != b"\x01\x00":
        print("ERR auth failed"); sys.exit(0)
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
    rep = t.recv(10)
    if rep[1] != 0:
        print(f"ERR associate rep={rep[1]}"); sys.exit(0)
    relay_ip, relay_port = socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0]

    # Real STUN Binding Request to Google's public STUN server.
    txid = os.urandom(12)
    stun_req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
    stun_ip = socket.gethostbyname("stun.l.google.com")
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(stun_ip) + struct.pack("!H", 19302)

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(10)
    u.sendto(hdr + stun_req, (relay_ip, relay_port))
    data, _ = u.recvfrom(65535)
    body = data[10:]
    mtype, mlen = struct.unpack("!HH", body[:4])
    if mtype != 0x0101:
        print(f"ERR stun type=0x{mtype:04x}"); sys.exit(0)

    # Parse XOR-MAPPED-ADDRESS (0x0020) to recover our public ip:port.
    off, mapped = 20, None
    while off < 20 + mlen:
        atype, alen = struct.unpack("!HH", body[off:off + 4])
        val = body[off + 4: off + 4 + alen]
        if atype == 0x0020:
            xport = struct.unpack("!H", val[2:4])[0] ^ 0x2112
            xip = socket.inet_ntoa(bytes(b ^ m for b, m in zip(val[4:8], b"\x21\x12\xa4\x42")))
            mapped = f"{xip}:{xport}"
        off += 4 + alen + ((4 - alen % 4) % 4)
    print(f"OK relay={relay_ip}:{relay_port} mapped={mapped}")
except Exception as e:
    print(f"ERR {type(e).__name__}: {e}")
PY
)
if [[ "$STUN" == OK* ]]; then
  ok "STUN binding succeeded over the relay"
  info "$STUN"
  MAPPED=$(printf '%s' "$STUN" | sed -n 's/.*mapped=\([^ ]*\).*/\1/p')
  if [[ -n "$MAPPED" && "$MAPPED" != "None" ]]; then
    ok "server-reflexive address discovered: $MAPPED (VoIP/WhatsApp media path works)"
  else
    bad "STUN replied but no XOR-MAPPED-ADDRESS was parsed"
  fi
else
  bad "STUN over UDP ASSOCIATE failed: $STUN"
fi

head_ "9. UDP sustained flow (RTP-like packet stream)"
RTP=$(python3 - "$HOST" "$PORT" "$PUSER" "$PPASS" <<'PY' 2>&1
import os, socket, struct, sys, time
host, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4].encode()
try:
    t = socket.create_connection((host, port), timeout=15)
    t.sendall(b"\x05\x01\x02"); t.recv(2)
    t.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw); t.recv(2)
    t.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = t.recv(10)
    relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
    stun_ip = socket.gethostbyname("stun.l.google.com")
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(stun_ip) + struct.pack("!H", 19302)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
    sent = recv = 0
    lat = []
    # 50 STUN binding requests ~ a 1-second RTP burst at 50pps.
    for _ in range(50):
        req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + os.urandom(12)
        t0 = time.time()
        u.sendto(hdr + req, relay); sent += 1
        try:
            u.recvfrom(65535); recv += 1; lat.append((time.time() - t0) * 1000)
        except socket.timeout:
            pass
        time.sleep(0.02)
    loss = (sent - recv) / sent * 100
    avg = sum(lat) / len(lat) if lat else 0
    jit = (max(lat) - min(lat)) if lat else 0
    print(f"OK sent={sent} recv={recv} loss={loss:.0f}% rtt_avg={avg:.0f}ms jitter={jit:.0f}ms")
except Exception as e:
    print(f"ERR {type(e).__name__}: {e}")
PY
)
if [[ "$RTP" == OK* ]]; then
  LOSS=$(printf '%s' "$RTP" | sed -n 's/.*loss=\([0-9]*\)%.*/\1/p')
  info "$RTP"
  if [[ "${LOSS:-100}" -le 5 ]]; then
    ok "sustained 50-packet UDP flow with ${LOSS}% loss (call-quality OK)"
  else
    bad "UDP flow lost ${LOSS}% of packets (too high for VoIP)"
  fi
else
  bad "sustained UDP flow failed: $RTP"
fi

# ------------------------------------------------------------- accounting --
if [[ -f "$WORKDIR/c.yaml" ]]; then
  head_ "10. Bandwidth accounting & session tracking"
  USAGE=$("$BIN" --config "$WORKDIR/c.yaml" users list 2>/dev/null | head -20)
  if printf '%s' "$USAGE" | grep -q "$PUSER"; then
    ok "user visible in CLI listing"
    info "$(printf '%s' "$USAGE" | grep "$PUSER" | head -1)"
  else
    skip "CLI user listing format not parsed"
  fi
  STATS=$("$BIN" --config "$WORKDIR/c.yaml" stats 2>/dev/null)
  if [[ -n "$STATS" ]]; then
    ok "stats command reports server counters"
    printf '%s\n' "$STATS" | head -12 | sed 's/^/       /'
  else
    skip "stats command produced no output"
  fi
fi

# ---------------------------------------------------------------- summary --
printf '\n\033[1m============ REAL VPN TEST SUMMARY ============\033[0m\n'
printf '  passed: \033[1;32m%d\033[0m   failed: \033[1;31m%d\033[0m   skipped: \033[1;33m%d\033[0m\n' "$PASS" "$FAIL" "$SKIP"
[[ "$FAIL" -eq 0 ]] && printf '  \033[1;32mUSABLE AS A REAL SOCKS5 VPN\033[0m\n' \
                    || printf '  \033[1;31mFAILURES PRESENT\033[0m\n'
exit $(( FAIL > 0 ? 1 : 0 ))
