#!/usr/bin/env bash
# End-to-end production-readiness check for socks5-rs.
#
# Boots the release binary against a throwaway SQLite database and drives the
# real SOCKS5, UDP, REST API and observability surfaces over loopback. Every
# check is asserted; the script exits non-zero on the first hard failure and
# prints a PASS/FAIL summary.
#
#   ./scripts/e2e_test.sh [path-to-binary]
set -uo pipefail

BIN="${1:-./target/release/socks5-rs}"
PASS=0
FAIL=0
WORKDIR="$(mktemp -d)"
PIDS=()

ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; PASS=$((PASS + 1)); }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); }
head_() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  sleep 0.3
  for p in "${PIDS[@]:-}"; do kill -9 "$p" 2>/dev/null; done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

# assert_eq EXPECTED ACTUAL LABEL
assert_eq() {
  if [[ "$1" == "$2" ]]; then ok "$3"; else bad "$3 (expected '$1', got '$2')"; fi
}

# Wait until a TCP port accepts connections (max ~10s).
wait_port() {
  local host="$1" port="$2" i
  for i in $(seq 1 100); do
    if nc -z "$host" "$port" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  return 1
}

command -v "$BIN" >/dev/null 2>&1 || [[ -x "$BIN" ]] || {
  echo "binary not found: $BIN (run: cargo build --release)" >&2
  exit 1
}

# ---------------------------------------------------------------- fixtures --
head_ "Fixtures"

# Upstream HTTP origin the proxy will connect to.
python3 -m http.server 18101 --bind 127.0.0.1 --directory "$WORKDIR" >/dev/null 2>&1 &
PIDS+=($!)
echo "hello-from-origin" > "$WORKDIR/probe.txt"

# UDP echo server for the UDP ASSOCIATE test.
python3 - "$WORKDIR/udp_echo.port" <<'PY' >/dev/null 2>&1 &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 18102))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(b"echo:" + data, addr)
PY
PIDS+=($!)

wait_port 127.0.0.1 18101 && ok "HTTP origin up on 127.0.0.1:18101" || bad "HTTP origin failed to start"
sleep 0.5

ADMIN_PW="AdminPw-$RANDOM$RANDOM"
PROXY_PW="ProxyPw-$RANDOM$RANDOM"
ADMIN_HASH="$("$BIN" hash-password "$ADMIN_PW")"
[[ "$ADMIN_HASH" == \$argon2* ]] && ok "hash-password emits Argon2id PHC" || bad "hash-password output unexpected"

export SOCKS5_JWT_SECRET="$(openssl rand -hex 32)"

cat > "$WORKDIR/config.yaml" <<EOF
server:
  listen: "127.0.0.1:11080"
  workers: 2
  reuse_port: false
  handshake_timeout: 10s
  connect_timeout: 10s
  idle_timeout: 60s
  max_connections: 1000
auth:
  allow_no_auth: false
  enable_userpass: true
acl:
  deny_dst_cidrs: []
  deny_dst_ports: [25]
rate_limit:
  enabled: false
brute_force:
  enabled: true
  max_failures: 50
  window: 60s
  ban_duration: 5s
tls:
  enabled: false
logging:
  level: info
  format: json
api:
  enabled: true
  listen: "127.0.0.1:18080"
  jwt_secret: "set-via-environment"
  admin_username: admin
  admin_password_hash: "$ADMIN_HASH"
metrics:
  enabled: true
  listen: "127.0.0.1:19090"
database:
  enabled: true
  driver: sqlite
  url: "sqlite://$WORKDIR/socks5.db?mode=rwc"
  auto_migrate: true
udp:
  enabled: true
  session_timeout: 30s
  relay_port_min: 41000
  relay_port_max: 41010
EOF

# ------------------------------------------------------------ config gate --
head_ "Configuration validation"
if "$BIN" --config "$WORKDIR/config.yaml" validate-config >/dev/null 2>&1; then
  ok "validate-config accepts the config"
else
  bad "validate-config rejected the config"
fi

cat > "$WORKDIR/bad.yaml" <<'EOF'
server:
  listen: "not-a-socket-addr"
EOF
if "$BIN" --config "$WORKDIR/bad.yaml" validate-config >/dev/null 2>&1; then
  bad "validate-config accepted an invalid config"
else
  ok "validate-config rejects an invalid config"
fi

# -------------------------------------------------------------- boot proxy --
head_ "Server startup"
"$BIN" --config "$WORKDIR/config.yaml" start >"$WORKDIR/server.log" 2>&1 &
SERVER_PID=$!
PIDS+=("$SERVER_PID")

wait_port 127.0.0.1 11080 && ok "SOCKS5 listener up on 127.0.0.1:11080" || bad "SOCKS5 listener did not start"
wait_port 127.0.0.1 18080 && ok "REST API up on 127.0.0.1:18080" || bad "REST API did not start"
wait_port 127.0.0.1 19090 && ok "metrics server up on 127.0.0.1:19090" || bad "metrics server did not start"

# ---------------------------------------------------------------- REST API --
head_ "REST API: auth"
LOGIN=$(curl -sS -X POST http://127.0.0.1:18080/api/login \
  -H 'content-type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")
TOKEN=$(printf '%s' "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
[[ -n "$TOKEN" ]] && ok "admin login returns a JWT" || bad "admin login failed: $LOGIN"
AUTH="authorization: Bearer $TOKEN"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18080/api/login \
  -H 'content-type: application/json' -d '{"username":"admin","password":"wrong-password"}')
assert_eq "401" "$CODE" "wrong admin password rejected (401)"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/users)
assert_eq "401" "$CODE" "unauthenticated /api/users rejected (401)"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/users \
  -H 'authorization: Bearer not.a.real.token')
assert_eq "401" "$CODE" "forged JWT rejected (401)"

head_ "REST API: user CRUD"
CREATE=$(curl -sS -X POST http://127.0.0.1:18080/api/users -H "$AUTH" \
  -H 'content-type: application/json' \
  -d "{\"username\":\"e2euser\",\"password\":\"$PROXY_PW\",\"bandwidth_limit\":0,\"tags\":[\"e2e\"]}")
USER_ID=$(printf '%s' "$CREATE" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("uuid",""))' 2>/dev/null)
[[ -n "$USER_ID" ]] && ok "create user via API" || bad "create user failed: $CREATE"

HASH_LEAK=$(printf '%s' "$CREATE" | python3 -c 'import sys,json;print("yes" if "password_hash" in json.load(sys.stdin) else "no")' 2>/dev/null)
assert_eq "no" "$HASH_LEAK" "password_hash never exposed in user JSON"

COUNT=$(curl -sS http://127.0.0.1:18080/api/users -H "$AUTH" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)))')
assert_eq "1" "$COUNT" "list users returns the created user"

# ------------------------------------------------------------ SOCKS5 proxy --
head_ "SOCKS5 CONNECT"
BODY=$(curl -sS --max-time 15 -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" \
  http://127.0.0.1:18101/probe.txt 2>/dev/null)
assert_eq "hello-from-origin" "$BODY" "authenticated CONNECT relays HTTP payload"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 \
  -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" http://127.0.0.1:18101/probe.txt 2>/dev/null)
assert_eq "200" "$CODE" "proxied request returns HTTP 200"

if curl -sS --max-time 10 -x "socks5h://e2euser:wrong-pass@127.0.0.1:11080" \
     http://127.0.0.1:18101/probe.txt >/dev/null 2>&1; then
  bad "wrong proxy password was accepted"
else
  ok "wrong proxy password rejected"
fi

if curl -sS --max-time 10 -x "socks5h://127.0.0.1:11080" \
     http://127.0.0.1:18101/probe.txt >/dev/null 2>&1; then
  bad "anonymous access allowed despite allow_no_auth=false"
else
  ok "anonymous access denied (allow_no_auth=false)"
fi

# Destination port 25 is in deny_dst_ports.
if curl -sS --max-time 10 -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" \
     telnet://127.0.0.1:25 >/dev/null 2>&1; then
  bad "ACL did not block denied destination port 25"
else
  ok "ACL blocks denied destination port 25"
fi

head_ "SOCKS5 concurrency"
# Wait only on these curls: the fixture servers are long-lived children, so a
# bare `wait` would block forever.
CONC_PIDS=()
for i in $(seq 1 20); do
  ( curl -sS --max-time 15 -o /dev/null -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" \
      http://127.0.0.1:18101/probe.txt 2>/dev/null && echo ok >> "$WORKDIR/conc.txt" ) &
  CONC_PIDS+=($!)
done
for p in "${CONC_PIDS[@]}"; do wait "$p" 2>/dev/null; done
CONC_OK=$(grep -c ok "$WORKDIR/conc.txt" 2>/dev/null || echo 0)
assert_eq "20" "$CONC_OK" "20 concurrent proxied requests all succeed"

# ------------------------------------------------------------------ UDP ---
head_ "SOCKS5 UDP ASSOCIATE"
UDP_RESULT=$(python3 - "$PROXY_PW" <<'PY' 2>&1
import socket, struct, sys
pw = sys.argv[1].encode()
user = b"e2euser"
t = socket.create_connection(("127.0.0.1", 11080), timeout=10)
t.sendall(b"\x05\x01\x02")                       # greet: userpass
assert t.recv(2) == b"\x05\x02", "method negotiation failed"
t.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
assert t.recv(2) == b"\x01\x00", "userpass auth failed"
t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")  # UDP ASSOCIATE
rep = t.recv(10)
assert rep[1] == 0, f"associate rejected rep={rep[1]}"
relay_ip = socket.inet_ntoa(rep[4:8]); relay_port = struct.unpack("!H", rep[8:10])[0]
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(10)
pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 18102) + b"ping"
u.sendto(pkt, (relay_ip, relay_port))
data, _ = u.recvfrom(65535)
print(f"OK {relay_ip}:{relay_port} {data[10:].decode()}")
PY
)
if [[ "$UDP_RESULT" == OK*echo:ping ]]; then
  ok "UDP ASSOCIATE relays a datagram round-trip ($UDP_RESULT)"
else
  bad "UDP ASSOCIATE failed: $UDP_RESULT"
fi

# ------------------------------------------------------ observability APIs --
head_ "Observability"
CODE=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:19090/livez)
assert_eq "200" "$CODE" "/livez returns 200"
CODE=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:19090/readyz)
assert_eq "200" "$CODE" "/readyz returns 200 (database reachable)"
METRICS=$(curl -sS http://127.0.0.1:19090/metrics)
printf '%s' "$METRICS" | grep -q 'socks5' && ok "/metrics exposes Prometheus series" || bad "/metrics missing socks5 series"

STATS=$(curl -sS http://127.0.0.1:18080/api/stats -H "$AUTH")
TOTAL=$(printf '%s' "$STATS" | python3 -c 'import sys,json;print(json.load(sys.stdin)["total_connections"])' 2>/dev/null)
[[ "${TOTAL:-0}" -gt 0 ]] && ok "stats report proxied connections (total=$TOTAL)" || bad "stats did not count connections: $STATS"

AUTH_OK=$(printf '%s' "$STATS" | python3 -c 'import sys,json;print(json.load(sys.stdin)["auth_successes"])' 2>/dev/null)
[[ "${AUTH_OK:-0}" -gt 0 ]] && ok "stats report successful authentications (n=$AUTH_OK)" || bad "auth_successes not counted"

if "$BIN" --config "$WORKDIR/config.yaml" healthcheck >/dev/null 2>&1; then
  ok "CLI healthcheck exits 0"
else
  bad "CLI healthcheck failed"
fi

# ------------------------------------------------------- backup / restore --
head_ "Backup & restore"
curl -sS -D "$WORKDIR/backup.headers" http://127.0.0.1:18080/api/backup -H "$AUTH" -o "$WORKDIR/backup.json"
grep -qi 'content-disposition: attachment' "$WORKDIR/backup.headers" \
  && ok "backup sets Content-Disposition attachment" || bad "backup missing Content-Disposition"
HAS_HASH=$(python3 -c 'import json;d=json.load(open("'"$WORKDIR"'/backup.json"));print("yes" if d["users"][0]["password_hash"].startswith("$argon2") else "no")' 2>/dev/null)
assert_eq "yes" "$HAS_HASH" "backup includes Argon2 password hash"

curl -sS -X DELETE "http://127.0.0.1:18080/api/users/$USER_ID" -H "$AUTH" >/dev/null
COUNT=$(curl -sS http://127.0.0.1:18080/api/users -H "$AUTH" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)))')
assert_eq "0" "$COUNT" "user deleted before restore"

RESTORE=$(curl -sS -X POST http://127.0.0.1:18080/api/restore -H "$AUTH" \
  -H 'content-type: application/json' --data-binary "@$WORKDIR/backup.json")
N=$(printf '%s' "$RESTORE" | python3 -c 'import sys,json;print(json.load(sys.stdin)["users_restored"])' 2>/dev/null)
assert_eq "1" "$N" "restore reports 1 user restored"

BODY=$(curl -sS --max-time 15 -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" \
  http://127.0.0.1:18101/probe.txt 2>/dev/null)
assert_eq "hello-from-origin" "$BODY" "restored user can authenticate and proxy"

CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18080/api/restore \
  -H "$AUTH" -H 'content-type: application/json' -d '{"version":99,"created_at":"2026-01-01T00:00:00Z","app_version":"x","tenants":[],"users":[]}')
assert_eq "400" "$CODE" "restore rejects unsupported schema version (400)"

# ------------------------------------------------------ lifecycle signals --
head_ "Lifecycle"
kill -HUP "$SERVER_PID" 2>/dev/null
sleep 1.5
if kill -0 "$SERVER_PID" 2>/dev/null; then ok "survives SIGHUP (config reload)"; else bad "died on SIGHUP"; fi
BODY=$(curl -sS --max-time 15 -x "socks5h://e2euser:$PROXY_PW@127.0.0.1:11080" \
  http://127.0.0.1:18101/probe.txt 2>/dev/null)
assert_eq "hello-from-origin" "$BODY" "proxy still serves traffic after reload"

RELOAD=$(curl -sS -X POST http://127.0.0.1:18080/api/reload -H "$AUTH")
printf '%s' "$RELOAD" | grep -q reloaded && ok "POST /api/reload succeeds" || bad "api reload failed: $RELOAD"

kill -TERM "$SERVER_PID" 2>/dev/null
for i in $(seq 1 50); do kill -0 "$SERVER_PID" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$SERVER_PID" 2>/dev/null; then bad "did not exit within 10s of SIGTERM"; else ok "graceful shutdown on SIGTERM"; fi

grep -qi 'panic' "$WORKDIR/server.log" && bad "panic found in server log" || ok "no panics in server log"

# --------------------------------------------------------- SOCKS over TLS --
head_ "SOCKS-over-TLS"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$WORKDIR/tls.key" -out "$WORKDIR/tls.crt" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
sed -e 's|^  listen: "127.0.0.1:11080"|  listen: "127.0.0.1:11081"|' \
    -e 's|^  enabled: false$|  enabled: true|' \
    -e "s|^tls:|tls:|" "$WORKDIR/config.yaml" > "$WORKDIR/tls-config.yaml"
python3 - "$WORKDIR/tls-config.yaml" "$WORKDIR/tls.crt" "$WORKDIR/tls.key" <<'PY'
import re, sys
path, crt, key = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
s = re.sub(r"tls:\n(?:  .*\n)*", f'tls:\n  enabled: true\n  cert: "{crt}"\n  key: "{key}"\n', s, count=1)
s = s.replace('listen: "127.0.0.1:18080"', 'listen: "127.0.0.1:18081"')
s = s.replace('listen: "127.0.0.1:19090"', 'listen: "127.0.0.1:19091"')
open(path, "w").write(s)
PY
"$BIN" --config "$WORKDIR/tls-config.yaml" start >"$WORKDIR/tls-server.log" 2>&1 &
TLS_PID=$!
PIDS+=("$TLS_PID")
if wait_port 127.0.0.1 11081; then
  ok "TLS-enabled SOCKS listener starts"
  if echo | openssl s_client -connect 127.0.0.1:11081 2>/dev/null | grep -q "CN *= *localhost"; then
    ok "TLS handshake succeeds on the SOCKS port"
  else
    bad "TLS handshake failed on the SOCKS port"
  fi
  # A plaintext SOCKS greeting must be rejected as a TLS record, not answered.
  RAW=$(printf '\x05\x01\x00' | nc -w 2 127.0.0.1 11081 | xxd -p | head -c 6)
  if [[ "$RAW" == 15* ]]; then
    ok "plain SOCKS5 rejected with a TLS alert (TLS enforced)"
  else
    bad "expected TLS alert for plaintext client, got '$RAW'"
  fi
  kill "$TLS_PID" 2>/dev/null
else
  bad "TLS-enabled server failed to start"
  tail -5 "$WORKDIR/tls-server.log"
fi

# ------------------------------------------------------------------ summary --
printf '\n\033[1m================ E2E SUMMARY ================\033[0m\n'
printf '  passed: \033[1;32m%d\033[0m\n  failed: \033[1;31m%d\033[0m\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]] && printf '  \033[1;32mALL CHECKS PASSED\033[0m\n' || printf '  \033[1;31mFAILURES PRESENT\033[0m\n'
exit $(( FAIL > 0 ? 1 : 0 ))
