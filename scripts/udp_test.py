#!/usr/bin/env python3
"""Manual end-to-end SOCKS5 UDP ASSOCIATE test against the Docker stack.

Performs userpass auth, UDP ASSOCIATE, then relays a real DNS query for
example.com to 8.8.8.8:53 through the proxy relay and validates the response.
"""
import socket
import struct
import sys

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 1080
USER = b"testuser"
PASSWD = b"TestPass123"
DNS_SERVER = "8.8.8.8"


def dns_query(name: str) -> bytes:
    tid = b"\x12\x34"
    flags = b"\x01\x00"  # standard query, recursion desired
    counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
    q = b"".join(
        struct.pack("B", len(label)) + label.encode() for label in name.split(".")
    ) + b"\x00"
    qtype_class = b"\x00\x01\x00\x01"  # A, IN
    return tid + flags + counts + q + qtype_class


def main() -> int:
    tcp = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=10)

    # Greeting: VER=5, 1 method, userpass(0x02)
    tcp.sendall(b"\x05\x01\x02")
    ver, method = tcp.recv(2)
    assert ver == 5 and method == 0x02, f"expected userpass, got {ver},{method}"

    # RFC 1929 userpass
    auth = b"\x01" + bytes([len(USER)]) + USER + bytes([len(PASSWD)]) + PASSWD
    tcp.sendall(auth)
    aver, astatus = tcp.recv(2)
    assert aver == 1 and astatus == 0, f"auth failed: {aver},{astatus}"
    print("auth: OK")

    # UDP ASSOCIATE: VER=5 CMD=3 RSV=0 ATYP=1 0.0.0.0:0
    tcp.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
    reply = tcp.recv(10)
    ver, rep, _rsv, atyp = reply[0], reply[1], reply[2], reply[3]
    assert ver == 5 and rep == 0x00, f"associate failed: rep={rep}"
    assert atyp == 0x01, f"expected IPv4 bnd addr, got atyp={atyp}"
    adv_ip = socket.inet_ntoa(reply[4:8])
    adv_port = struct.unpack("!H", reply[8:10])[0]
    print(f"associate: OK  advertised relay = {adv_ip}:{adv_port}")

    # The advertised IP may be container-internal (advertised_ip unset). The port
    # is published on the host, so send to 127.0.0.1:<adv_port> for this local test.
    relay_target = (PROXY_HOST, adv_port)
    print(f"sending UDP to published relay {relay_target[0]}:{relay_target[1]}")

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(10)

    # SOCKS UDP header: RSV(2)=0 FRAG(1)=0 ATYP=1 DSTADDR(4) DSTPORT(2) + DATA
    header = b"\x00\x00\x00\x01" + socket.inet_aton(DNS_SERVER) + struct.pack("!H", 53)
    udp.sendto(header + dns_query("example.com"), relay_target)

    data, _ = udp.recvfrom(4096)
    # Strip SOCKS UDP header (10 bytes for IPv4) to get the DNS response.
    assert len(data) > 10, f"short response: {len(data)} bytes"
    dns_resp = data[10:]
    ancount = struct.unpack("!H", dns_resp[6:8])[0]
    print(f"relay response: OK  {len(dns_resp)} bytes DNS, answers={ancount}")
    assert ancount >= 1, "DNS response had no answers"
    print("\nUDP ASSOCIATE relay works end-to-end.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
