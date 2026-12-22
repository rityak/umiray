# Встроенный сценарий. Только внутри нового пространства имён от umiray-check.
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
[[ $$ == 1 && $(ip -o link show | wc -l) == 1 && $(ip -o link show lo) ]] || exit 10
trap 'exit 10' ERR
ip link set lo up
ip link add lab0 type veth peer name lab1
unshare -n sleep 60 &
peer=$!
for i in {1..100}; do
    [[ /proc/$$/ns/net -ef /proc/$peer/ns/net ]] || break
    sleep .01
done
[[ ! /proc/$$/ns/net -ef /proc/$peer/ns/net ]] || exit 10
ip link set lab1 netns "$peer"
ip addr add 198.51.100.1/30 dev lab0
ip link set lab0 up
ip route add default via 198.51.100.2
other=(nsenter -t "$peer" -n)
"${other[@]}" ip link set lo up
"${other[@]}" ip addr add 198.51.100.2/30 dev lab1
"${other[@]}" ip addr add 203.0.113.1/32 dev lo
"${other[@]}" ip link set lab1 up
trap - ERR
if [[ $1 == nft ]]; then
    probe() { ping -n -q -c 1 -W 1 "$@" 203.0.113.1; }
    probe -e 101 || exit 11
    nft add table inet foreign_test
    nft -f - <<<"$2" || exit 12
    if probe -e 102; then exit 13; fi
    nft list table inet umiray_ks | grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ drop' || exit 13
    probe -e 103 -m 4112 || exit 14
    nft -f - <<<"$3" || exit 15
    if nft list table inet umiray_ks 2>/dev/null; then exit 15; fi
    nft list table inet foreign_test && probe -e 104 || exit 15
else
    "${other[@]}" "$0" --lab-peer &
    server=$!
    for i in {1..100}; do
        "${other[@]}" ss -H -ltn 'sport = :19876' | grep -q 19876 && break
        sleep .02
    done
    kill -0 "$server" || exit 16
    if [[ -n $2 ]]; then
        ping -n -q -c 1 -W 1 -e 110 203.0.113.1 || exit 11
        nft -f - <<<"$2" || exit 12
        "$0" --lab-tun "$1" guard
        if ping -n -q -c 1 -W 1 -e 111 203.0.113.1; then exit 13; fi
        nft -f - <<<"$3" || exit 15
        ping -n -q -c 1 -W 1 -e 112 203.0.113.1 || exit 15
    else
        "$0" --lab-tun "$1"
    fi
fi
