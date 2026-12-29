#!/usr/bin/env bash
# Exercise the generated TUN profile with a simulated ISP and a deliberately
# unreachable VPN. Nothing on the real host, including DNS, should be accessed.
set -euo pipefail
umask 077
[[ $$ == 1 && -z "$(ip -o link show | grep -v ' lo:')" ]] || {
    echo 'Use unshare --mount --net --pid --fork --mount-proc' >&2
    exit 2
}
box="$(realpath "$1")"
cd "$(dirname "$0")/.."
source ./veiltrium.sh
mount -t tmpfs -o mode=755 none /run
mount -t sysfs sysfs /sys
trap 'jobs -pr | xargs -r kill 2>/dev/null || true' EXIT
ip link set lo up
ip netns add isp
isp() { ip netns exec isp "$@"; }
ip link add outer type veth peer name wan netns isp
ip addr add 192.0.2.1/24 dev outer
ip addr add 2001:db8:aa::1/64 dev outer nodad
ip link set outer up
isp ip link set lo up
isp ip addr add 192.0.2.2/24 dev wan
isp ip addr add 2001:db8:aa::2/64 dev wan nodad
isp ip link set wan up
ip route add default via 192.0.2.2
ip -6 route add default via 2001:db8:aa::2
for addr in 2.56.24.1/32 9.9.9.9/32 2001:640::1/128 2606:4700:4700::1111/128; do
    isp ip addr add "$addr" dev lo
done
mkdir /run/html
echo direct > /run/html/probe
isp python3 -m http.server 8888 -b :: --directory /run/html >/run/isp.log 2>&1 &

# Synthetic credentials and policy. Test the same generator as the panel and CLI.
profile() {
    HOST=198.51.100.7 HY2_SNI=hy.example.org H_AUTH=userpass H_PASSWORD=synthetic \
        PK_SHA="$pin" R_SITE="" R_UUID="" RU_READY="$1" client_singbox_profile_json main
}
pin="$(openssl rand -base64 32)"
RU_ROUTES=/run/routes.json
echo '{"domains":["ru","xn--p1ai","xn--80adxhks"],"direct":["2.56.24.0/22","2001:640::/32"]}' > "$RU_ROUTES"
profile 1 > /run/split.json
profile 0 > /run/full.json

probe() {
    local want="$1" host="$2" got=""
    shift 2
    got="$(curl -q --noproxy '*' -sf --connect-timeout 2 --max-time 2 "$@" "http://$host:8888/probe" || true)"
    [[ "${got:-blocked}" == "$want" ]] || {
        printf 'Expected %s for %s, got %s\n' "$want" "$host" "${got:-blocked}" >&2
        return 1
    }
}
for _ in {1..50}; do
    if curl -q --noproxy '*' -fs --max-time 1 http://9.9.9.9:8888/probe >/dev/null; then break; fi
    sleep .1
done
check_routes() {
    probe "$1" 2.56.24.1
    probe "$1" '[2001:640::1]'
    probe "$1" example.ru --resolve example.ru:8888:9.9.9.9
    probe "$2" 9.9.9.9
    probe "$2" '[2606:4700:4700::1111]'
    probe "$2" example.guru --resolve example.guru:8888:9.9.9.9
}
check_routes direct direct
for name in split full; do
    "$box" run -c "/run/$name.json" > /run/box.log 2>&1 &
    pid=$!
    for _ in {1..60}; do
        if ip route get 9.9.9.9 | grep -F 'dev tun' >/dev/null; then break; fi
        sleep .1
    done
    kill -0 "$pid" || { cat /run/box.log; exit 1; }
    ip route get 9.9.9.9 | grep -F 'dev tun' >/dev/null
    ip -6 route get 2606:4700:4700::1111 | grep -F 'dev tun' >/dev/null
    if [[ "$name" == split ]]; then check_routes direct blocked
    else check_routes blocked blocked; fi
    kill "$pid"; wait "$pid" || true
    echo "sing-box $name: IPv4, IPv6 and domain routing passed"
done
