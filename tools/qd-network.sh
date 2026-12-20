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
$BIN --helper killswitch verify blocked - 0 1 1 | grep -Eq '^boot=[01]$'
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

# 11. T-215: Isolated service-worker cgroup v2 + SO_PEERCRED foreign IPC rejection + nftables rules.
SELF_CG=$(awk -F: '$1=="0"{print $3}' /proc/self/cgroup)
USER_CG=$(printf '%s\n' "$SELF_CG" | sed -E 's|(/user@[0-9]+\.service).*|\1|')
SVC_PARENT="/sys/fs/cgroup${USER_CG}"
if [ -d "$SVC_PARENT" ] && [ -w "$SVC_PARENT" ]; then
    python3 - "$BIN" "$SVC_PARENT" <<'PY'
import json, os, socket, struct, subprocess, sys, time

bin_path, svc_parent = sys.argv[1], sys.argv[2]
my_pid = os.getpid()
stat_raw = open(f"/proc/{my_pid}/stat").read()
my_ticks = stat_raw.rsplit(") ", 1)[1].split()[19]
sock_name = f"umiray-svc-nettest-{my_pid}"

env = os.environ.copy()
env["UMIRAY_TEST_CGROUP_PARENT"] = svc_parent
worker = subprocess.Popen(
    [bin_path, "--helper", "service-worker", sock_name, str(my_pid), my_ticks],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
)
try:
    ready = worker.stdout.readline().strip()
    assert ready.startswith("UMIRAY_SERVICE_READY "), f"unexpected ready line: {ready!r} stderr={worker.stderr.read()!r}"
    _, level, rel_cg, wpid = ready.split()
    cg_full = os.path.join("/sys/fs/cgroup", rel_cg)
    assert os.path.isdir(cg_full), f"cgroup missing: {cg_full}"

    # Apply blocked policy WITH service cgroup, verify passes WITH it and fails WITHOUT it.
    subprocess.run([bin_path, "--helper", "killswitch", "apply", "blocked", "-", "0", "1", "0", rel_cg], check=True)
    subprocess.run([bin_path, "--helper", "killswitch", "verify", "blocked", "-", "0", "1", "0", rel_cg], check=True, stdout=subprocess.DEVNULL)
    bad_ver = subprocess.run([bin_path, "--helper", "killswitch", "verify", "blocked", "-", "0", "1", "0", "-"], capture_output=True)
    assert bad_ver.returncode != 0, "verify without service_cgroup must fail when rule is present"

    # Active VPN policies MUST reject service_cgroup.
    for kind, dev, mark in [("mihomo", "Meta", "6666"), ("qd", "qd0", "23921"), ("transition", "-", "23921")]:
        rej = subprocess.run([bin_path, "--helper", "killswitch", "apply", kind, dev, mark, "1", "0", rel_cg], capture_output=True)
        assert rej.returncode != 0, f"policy {kind} must reject service_cgroup"

    # Foreign PID (even same UID!) MUST be rejected by worker SO_PEERCRED.
    foreign = subprocess.run([
        sys.executable, "-c",
        f"""
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
s.connect(b'\\0{sock_name}')
payload = json.dumps({{"op": "resolveDns", "host": "198.51.100.1", "allow_ipv6": False}}).encode()
try:
    s.sendall(struct.pack('!I', len(payload)) + payload)
    data = s.recv(64)
    assert data == b'', f'foreign PID got reply: {{data!r}}'
except (BrokenPipeError, ConnectionResetError):
    pass
"""
    ], check=True)

    # Owner PID gets a valid typed response for IP literal without touching network.
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(b"\0" + sock_name.encode())
    payload = json.dumps({"op": "resolveDns", "host": "198.51.100.7", "allow_ipv6": False}).encode()
    s.sendall(struct.pack("!I", len(payload)) + payload)
    meta_len = struct.unpack("!I", s.recv(4))[0]
    meta = json.loads(s.recv(meta_len).decode())
    body_len = struct.unpack("!I", s.recv(4))[0]
    assert body_len == 0
    assert meta["kind"] == "dns" and meta["answer"]["ips"] == ["198.51.100.7"], meta
    s.close()

    # Witness: packets from INSIDE service cgroup pass TCP 443, while DNS 53/853 is still dropped;
    # packets from OUTSIDE service cgroup are dropped on both TCP 443 and DNS 853.
    subprocess.run(["nft", "add table inet witness_svc"], check=True)
    subprocess.run(["nft", "add chain inet witness_svc out { type filter hook output priority 10; policy accept; }"], check=True)
    subprocess.run(["nft", "add rule inet witness_svc out oifname \"uplink\" ip daddr 203.0.113.77 tcp dport 443 counter"], check=True)
    subprocess.run(["nft", "add rule inet witness_svc out oifname \"uplink\" ip daddr 203.0.113.77 tcp dport 853 counter"], check=True)
    subprocess.run(["nft", "add rule inet witness_svc out oifname \"uplink\" ip daddr 203.0.113.88 tcp dport 443 counter"], check=True)

    # Outside cgroup -> 203.0.113.88:443 must be dropped (0 packets).
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as out_s:
        out_s.setblocking(False)
        out_s.connect_ex(("203.0.113.88", 443))

    # Inside cgroup (using the worker's cgroup) -> 203.0.113.77:443 allowed (1 packet), 853 dropped (0 packets).
    subprocess.run([
        "sh", "-eu", "-c",
        f"echo $$ > '{cg_full}/cgroup.procs'; python3 -c \"import socket\nfor p in (443, 853):\n s=socket.socket(); s.setblocking(False); s.connect_ex(('203.0.113.77', p)); s.close()\""
    ], check=True)

    out_nft = subprocess.check_output(["nft", "list", "table", "inet", "witness_svc"], text=True)
    subprocess.run(["nft", "delete", "table", "inet", "witness_svc"], check=True)
    assert '203.0.113.77 tcp dport 443 counter packets 1 ' in out_nft, out_nft
    assert '203.0.113.77 tcp dport 853 counter packets 0 ' in out_nft, out_nft
    assert '203.0.113.88 tcp dport 443 counter packets 0 ' in out_nft, out_nft

    # Switching to VPN (qd) revokes service_cgroup immediately.
    subprocess.run([bin_path, "--helper", "killswitch", "apply", "qd", "qd0", "23921", "0", "1", "-"], check=True)
    subprocess.run([bin_path, "--helper", "killswitch", "verify", "qd", "qd0", "23921", "0", "1", "-"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([bin_path, "--helper", "killswitch", "release"], check=True)
finally:
    if worker.stdin:
        worker.stdin.close()
    worker.wait(timeout=8)
assert not os.path.exists(cg_full), f"cgroup was not cleaned up: {cg_full}"
PY
fi

echo "OK: blocked(lan on/off + DNS), connecting, mihomo, qd(table 5200 guard, tcp!=53, udp/cidr/pref/rfc1918 blocked), service_cgroup(worker + SO_PEERCRED + nft), verify, release"
NET
