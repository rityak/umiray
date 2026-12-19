#!/bin/sh
# Linux, debug build. All routes, interfaces and nft rules live in a new network namespace.
set -eu
cd "$(dirname "$0")/../src-tauri"
exec unshare -Urnm sh -eu <<'NET'
mount -t sysfs sysfs /sys
ip link add uplink type dummy
ip link set uplink up
ip addr add 192.0.2.1/24 dev uplink
ip route add default dev uplink
ip -6 addr add 2001:db8:1::1/64 dev uplink nodad
ip -6 route add default dev uplink
ip link add lan type dummy
ip link set lan up
ip addr add 192.168.10.1/24 dev lan
ip link add qd0 type dummy
ip link set qd0 up
ip link add Meta type dummy
ip link set Meta up
ip rule add to 203.0.113.1 lookup main priority 5203
ip rule add to 10.200.0.1 lookup main priority 5203
ip -6 rule add to 2001:db8::1 lookup main priority 5203
ip rule add to 198.51.100.0/24 lookup main priority 5203
ip rule add to 203.0.113.2 lookup main priority 5204

BIN=target/debug/umiray-dev

probe_uplink() {
    nft 'add table inet witness'
    nft 'add chain inet witness out { type filter hook output priority 10; policy accept; }'
    for family in ipv4 ipv6; do
        nft "add rule inet witness out oifname uplink meta nfproto $family meta l4proto tcp counter"
        nft "add rule inet witness out oifname uplink meta nfproto $family meta l4proto udp counter"
    done
    nft "add rule inet witness out oifname lan meta nfproto ipv4 tcp dport 8080 counter"
    nft "add rule inet witness out oifname lan meta nfproto ipv4 tcp dport 53 counter"
    python3 - <<'PY'
import socket
for family, peer, other in [(socket.AF_INET, '203.0.113.1', '203.0.113.2'),
                            (socket.AF_INET6, '2001:db8::1', '2001:db8::2')]:
    probes = [(peer, 22), (peer, 2280), (peer, 443), (peer, 8443), (peer, 9001), (peer, 53), (other, 443)]
    if family == socket.AF_INET:
        probes.extend([('198.51.100.1', 22), ('203.0.113.3', 80), ('192.168.10.2', 8080), ('192.168.10.2', 53)])
    for addr, port in probes:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.setblocking(False)
            s.connect_ex((addr, port))
    for addr, port in [(peer, 53), (peer, 443)]:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            try:
                s.sendto(b'x', (addr, port))
            except OSError:
                pass
PY
    OUT=$(nft list table inet witness)
    nft delete table inet witness
    printf '%s\n' "$OUT"
}

assert_count() {
    printf '%s\n' "$1" | grep -F "$2" | grep -Eq "counter packets $3 " || {
        echo "FAIL: expected '$2' count=$3"
        printf '%s\n' "$1"
        exit 1
    }
}

# 1. Blocked with allow_lan=1: external TCP/UDP dropped, LAN 8080 allowed, LAN DNS 53 dropped.
$BIN --helper killswitch apply blocked - 0 1 1
$BIN --helper killswitch verify blocked - 0 1 1 | grep -q '^boot=0$'
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto udp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto udp" 0
assert_count "$RES" "oifname \"lan\" meta nfproto ipv4 tcp dport 8080" 1
assert_count "$RES" "oifname \"lan\" meta nfproto ipv4 tcp dport 53" 0

# 2. Blocked with allow_lan=0: LAN 8080 also dropped.
$BIN --helper killswitch apply blocked - 0 0 1
$BIN --helper killswitch verify blocked - 0 0 1 >/dev/null
RES=$(probe_uplink)
assert_count "$RES" "oifname \"lan\" meta nfproto ipv4 tcp dport 8080" 0

# 3. Connecting policy: unmarked dropped, no qd sets.
$BIN --helper killswitch apply connecting - 23921 1 1
$BIN --helper killswitch verify connecting - 23921 1 1 >/dev/null
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0

# 4. Mihomo policy: TUN + mark 6666, no qd sets, unmarked dropped.
$BIN --helper killswitch apply mihomo Meta 6666 1 1
$BIN --helper killswitch verify mihomo Meta 6666 1 1 >/dev/null
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0
if nft list set inet umiray_dev qd4 >/dev/null 2>&1; then
    echo "FAIL: qd4 set must not exist in mihomo policy"
    exit 1
fi

# 5. QD WITHOUT table 5200 qd0 route: peer sets stay empty, 0 uplink packets pass.
$BIN --helper killswitch apply qd qd0 23921 0 1
$BIN --helper killswitch verify qd qd0 23921 0 1 >/dev/null
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0

# 6. QD WITH table 5200 qd0 route and allow_qd_nodes=1:
#    TCP 22/2280/443/8443/9001 pass (5 packets); TCP 53, UDP, other IPs, CIDR, pref 5204, RFC1918 blocked.
ip route add default dev qd0 table 5200
$BIN --helper killswitch apply qd qd0 23921 0 1
$BIN --helper killswitch verify qd qd0 23921 0 1 >/dev/null
nft list set inet umiray_dev qd4 | grep -q '203.0.113.1'
nft list set inet umiray_dev qd6 | grep -q '2001:db8::1'
if nft list set inet umiray_dev qd4 | grep -q '10.200.0.1'; then
    echo "FAIL: RFC1918 IP must not enter @qd4"
    exit 1
fi
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 5
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 5
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto udp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto udp" 0

# 7. QD with allow_qd_nodes=0: sets absent, 0 uplink packets pass.
$BIN --helper killswitch apply qd qd0 23921 0 0
$BIN --helper killswitch verify qd qd0 23921 0 0 >/dev/null
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0

# 8. Immediate revocation on switch to blocked.
$BIN --helper killswitch apply blocked - 0 1 1
RES=$(probe_uplink)
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv4 meta l4proto tcp" 0
assert_count "$RES" "oifname \"uplink\" meta nfproto ipv6 meta l4proto tcp" 0

# 9. External table deletion detected by verify.
nft delete table inet umiray_dev
if $BIN --helper killswitch verify blocked - 0 1 1 >/dev/null 2>&1; then
    echo "FAIL: verify must fail after external table deletion"
    exit 1
fi

# 10. Re-apply and release removes table and verify fails.
$BIN --helper killswitch apply blocked - 0 1 1
$BIN --helper killswitch release
if $BIN --helper killswitch verify blocked - 0 1 1 >/dev/null 2>&1; then
    echo "FAIL: verify must fail after release"
    exit 1
fi

echo "OK: blocked(lan on/off + DNS), connecting, mihomo, qd(table 5200 guard, tcp!=53, udp/cidr/pref/rfc1918 blocked), verify, release"
NET
