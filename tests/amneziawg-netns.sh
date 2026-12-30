#!/usr/bin/env bash
# Run as root under unshare --mount --net --pid --fork --mount-proc. This test
# has no internet dependency. It must not change routes or sysctls on the host.
set -Eeuo pipefail
umask 077
[[ $$ == 1 && -z "$(ip -o link show | grep -v ' lo:')" ]] || {
    echo 'Use unshare --mount --net --pid --fork --mount-proc' >&2
    exit 2
}
node="$(realpath "$1")"
client="$(realpath "$2")"
awg="$(realpath "$3")"
routes="${4:-}"
mount -t tmpfs -o mode=755 none /run
mount -t sysfs sysfs /sys
mkdir -p /run/{amneziawg,vt-test,vt-creds,vt-stats}
chown nobody:nogroup /run/{vt-creds,vt-stats}
install -m 755 "$node" /run/veiltrium-node
node=/run/veiltrium-node
d=/run/vt-test
trap 'jobs -pr | xargs -r kill 2>/dev/null || true' EXIT

ip link set lo up
ip netns add device
ip link add outer type veth peer name wan netns device
ip addr add 192.0.2.1/24 dev outer
ip link set outer up
ip netns add internet
ip link add uplink type veth peer name outside netns internet
ip addr add 198.51.100.1/24 dev uplink
ip link set uplink up
ip route add default via 198.51.100.2
outside() { ip netns exec internet "$@"; }
outside ip link set lo up
outside ip addr add 198.51.100.2/24 dev outside
outside ip link set outside up
outside ip addr add 9.9.9.9/32 dev lo
outside ip addr add 169.254.169.254/32 dev lo
outside ip addr add 10.77.0.1/32 dev lo
# Two separated veth pairs. The "internet" side has no route to tunnel
# addresses, so a response proves source NAT and reverse forwarding work.
sysctl -qw net.ipv4.ip_forward=0
ip -6 addr add 2606:4700:1::1/64 dev uplink nodad
outside ip -6 addr add 2606:4700:1::2/64 dev outside nodad
outside ip -6 addr add 2606:4700:2::1/128 dev lo nodad
ip -6 route add default via 2606:4700:1::2
device() { ip netns exec device "$@"; }
device ip link set lo up
device ip addr add 192.0.2.2/24 dev wan
device ip link set wan up
device ip route add default via 192.0.2.1

state="$d/amneziawg.json"
printf 'alice active\nbob disabled\n' | "$node" plan --state "$state" --out "$d" --discover --reserved '443 8443'
"$node" info "$state" | jq -e '.enabled and .active==2 and .network.uplink=="uplink"' >/dev/null
"$node" profile "$state" alice 192.0.2.1 > "$d/phone.conf"
if "$node" profile "$state" bob 192.0.2.1 2>/dev/null; then exit 1; fi
if [[ -n "$routes" ]]; then "$node" profile "$state" alice 192.0.2.1 "$routes" > "$d/direct.conf"; fi
addr="$(sed -n 's/^Address = \([^,]*\),.*/\1/p' "$d/phone.conf")"
gateway="$(jq -r '.network.ipv4|sub("0/24$";"1")' "$state")"
mtu="$(jq '.network.mtu' "$state")"

start_server() {
    "$node" setup "$d/server.json" nobody
    install -m 400 -o nobody "$d/server.json" /run/vt-creds/server.json
    CREDENTIALS_DIRECTORY=/run/vt-creds RUNTIME_DIRECTORY=/run/vt-stats \
        setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs --bounding-set=-all "$node" serve &
    pid=$!
    for _ in {1..100}; do
        if [[ -s "/run/vt-stats/traffic.json" ]]; then break; fi
        kill -0 "$pid"
        sleep 0.1
    done
    jq -e '(.clients|keys)==["alice","main"] and (.clients.alice|keys)==["down","handshake","up"]' "/run/vt-stats/traffic.json" >/dev/null
}
start_server
if [[ -s "$d/direct.conf" ]]; then
    # Isolate all changes to nameservers as well as network interfaces.
    install -m 755 "$(dirname "$awg")/awg-quick" /run/awg-quick
    install -m 755 "$awg" /run/awg
    install -m 755 "$client" /run/amneziawg-go
    cat >/run/resolvconf <<'EOS'
#!/bin/bash
case $1 in
    -a) cat > /run/vt-test/dns ;;
    -d) rm -f /run/vt-test/dns ;;
    *) exit 1 ;;
esac
EOS
    chmod 755 /run/resolvconf
    linux_client() { device env PATH="/run:$PATH" python3 -I tools/awg-linux.py "$@"; }
    # An existing route must survive a failed start. Our interface, partially
    # installed routes and DNS settings must all be removed.
    if linux_client up "$d/phone.conf" >"$d/check.log" 2>&1; then echo 'full profile accepted'; exit 1; fi
    sed '/^\[Interface\]/a PostUp = true' "$d/direct.conf" > "$d/extra.conf"
    sed -E '/^AllowedIPs = /s/, [^,]+$//' "$d/direct.conf" > "$d/partial.conf"
    if linux_client up "$d/partial.conf" >"$d/check.log" 2>&1; then echo 'partial profile accepted'; exit 1; fi
    if linux_client up "$d/extra.conf" >"$d/check.log" 2>&1; then echo 'unexpected directive accepted'; exit 1; fi
    if device ip link show awg-vt-ru >/dev/null 2>&1 || [[ -e "$d/dns" ]]; then exit 1; fi
    conflict="$(sed -n 's/^AllowedIPs = //p' "$d/direct.conf" | cut -d, -f5 | tr -d ' ')"
    device ip route add "$conflict" dev wan
    if linux_client up "$d/direct.conf" >"$d/up.log" 2>&1; then echo 'conflicting route overwritten'; exit 1; fi
    if device ip link show awg-vt-ru >/dev/null 2>&1 || [[ -e "$d/dns" ]]; then exit 1; fi
    device ip route del "$conflict" dev wan
    linux_client up "$d/direct.conf"
    grep -Fx 'nameserver 1.1.1.1' "$d/dns" >/dev/null
    if linux_client up "$d/direct.conf" >"$d/duplicate.log" 2>&1; then echo 'duplicate interface accepted'; exit 1; fi
    [[ "$(device /run/awg show awg-vt-ru allowed-ips | awk '{print NF-1}')" == "$(sed -n 's/^AllowedIPs = //p' "$d/direct.conf" | tr ',' '\n' | wc -l)" ]]
    device ip route get 192.0.2.1 | grep -F 'dev wan' >/dev/null
    # A second address on the interface must not change the peer identity.
    device ip addr add 192.168.250.1/28 dev awg-vt-ru
    addr6="$(sed -n 's/^Address = .*, //p' "$d/direct.conf")"
    device ip -j route get 1.1.1.1 | jq -e --arg src "${addr%/*}" \
        '.[0] | .dev=="awg-vt-ru" and .prefsrc==$src' >/dev/null
    device ip -j -6 route get 2606:4700:2::1 | jq -e --arg src "${addr6%/*}" \
        '.[0] | .dev=="awg-vt-ru" and .prefsrc==$src' >/dev/null
    direct_ip="$(jq -r '.direct[0] | split("/")[0]' "$routes")"
    device ip route get "$direct_ip" | grep -F 'dev wan' >/dev/null
    direct_v6="$(jq -r '.direct[-1] | split("/")[0]' "$routes")"
    device ip -6 route add default dev wan
    device ip -6 route get "$direct_v6" | grep -F 'dev wan' >/dev/null
    device ip -6 route del default dev wan
    device ping -q -c 1 -W 4 "$gateway" >/dev/null
    linux_client down
    [[ ! -e "$d/dns" ]]
    device ip route get 1.1.1.1 | grep -F 'dev wan' >/dev/null
    echo 'Linux AmneziaWG split routing, conflict rollback and shutdown passed'
fi
ip netns exec device "$client" -f vtphone >"$d/client.log" 2>&1 &
for _ in {1..100}; do
    if [[ -S /run/amneziawg/vtphone.sock ]]; then break; fi
    sleep 0.1
done
apply() {
    sed -E '/^(Address|DNS|MTU) = /d' "$1" > "$d/device.conf"
    device "$awg" setconf vtphone "$d/device.conf" 2>"$d/setconf.log" || {
        echo 'The upstream awg tool rejected the generated profile' >&2
        exit 1
    }
}
apply "$d/phone.conf"
device ip addr add "$addr" dev vtphone
device ip -6 addr add "$(sed -n 's/^Address = .*, //p' "$d/phone.conf")" dev vtphone nodad
device ip link set vtphone mtu "$mtu" up
device ip route add "$gateway/32" dev vtphone
device ping -q -c 2 -W 4 "$gateway" >/dev/null
device ping -q -M "do" -s "$((mtu-28))" -c 1 -W 3 "$gateway" >/dev/null
if [[ -s "$d/direct.conf" ]]; then
    apply "$d/direct.conf"
    device ping -q -c 1 -W 4 "$gateway" >/dev/null
fi
sleep 2
jq -e '.clients.alice | .up>0 and .down>0 and .handshake>0' "/run/vt-stats/traffic.json" >/dev/null
echo 'AmneziaWG handshake, MTU and per-client counters passed'
kill "$pid"
wait "$pid"
"$node" teardown
rm -f "/run/vt-stats/traffic.json"
printf 'alice active\nbob disabled\n' | "$node" plan --state "$state" --out "$d" --reset alice
start_server
if device ping -q -c 1 -W 2 "$gateway" >/dev/null; then echo 'old key still accepted' >&2; exit 1; fi
"$node" profile "$state" alice 192.0.2.1 > "$d/new.conf"
apply "$d/new.conf"
device ping -q -c 2 -W 4 "$gateway" >/dev/null
echo 'AmneziaWG old key refused, rotated key accepted'

# The installer firewall, including the default-drop input and forward chains.
source ./veiltrium.sh
NODE_BIN="$node"; AWG_STATE="$state"; PUBLIC_IP=192.0.2.1
SCANNER_BLOCK=0; TT_ENABLE=0; HY2_UID=12345; SSH_SET=22; DNS_RULES=""
load_awg
firewall_text 0 > "$d/nft"
nft -c -f "$d/nft"
nft -f "$d/nft"
device ip route add 9.9.9.9/32 dev vtphone
device ping -q -c 2 -W 4 9.9.9.9 >/dev/null
if [[ -n "$AWG_DEV6" ]]; then
    device ip -6 route add 2606:4700:2::1/128 dev vtphone
    device ping -6 -q -c 2 -W 4 2606:4700:2::1 >/dev/null
    echo 'AmneziaWG IPv6 forwarding and NAT passed'
fi
for target in "$gateway" 169.254.169.254 10.77.0.1; do
    device ip route replace "$target/32" dev vtphone
    if device ping -q -c 1 -W 1 "$target" >/dev/null 2>&1; then echo 'forbidden destination reached' >&2; exit 1; fi
done
# An unchanged plan on a running host must keep its network and identity.
cp "$state" "$d/before"
printf 'alice active\nbob disabled\n' | "$node" plan --state "$state" --out "$d" --discover --managed
cmp -s "$d/before" "$state"
kill "$pid"; wait "$pid"
"$node" teardown
[[ "$(sysctl -n net.ipv4.conf.uplink.forwarding)" == 0 ]]
if ip link show vtawg0 >/dev/null 2>&1; then exit 1; fi
echo 'AmneziaWG firewall, NAT, private network isolation, idempotency and teardown passed'
