#!/usr/bin/env bash
# A simulated ISP. The sing-box VPN is deliberately unreachable. An optional
# TrustTunnel pair returns distinct responses on the same IPs over a second link.
set -euo pipefail
umask 077
[[ $$ == 1 && -z "$(ip -o link show | grep -v ' lo:')" ]] || {
    echo 'Use unshare --mount --net --pid --fork --mount-proc' >&2
    exit 2
}
box="$(realpath "$1")"
tt_client="${2:-}"
tt_endpoint="${3:-/usr/local/bin/trusttunnel_endpoint}"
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
targets=(2.56.24.1/32 9.9.9.9/32 2001:640::1/128 2606:4700:4700::1111/128)
for addr in "${targets[@]}"; do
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

# Serve the same probe on the simulated VPS and a second IP. The managed
# profile must only bypass TUN for the exact IP and port of the next update.
isp ip addr add 198.51.100.7/32 dev lo
isp python3 -m http.server 9443 -b 0.0.0.0 --directory /run/html >/run/isp-feed.log 2>&1 &
feed_pid=$!
HOST=198.51.100.7 HY2_SNI=hy.example.org H_AUTH=userpass H_PASSWORD=synthetic \
    PK_SHA="$pin" R_SITE="" R_UUID="" SUB_AUTO=1 SUB_DOMAIN=198.51.100.7 SUB_PORT=9443 \
    feed_singbox main > /run/subscription.json

probe() {
    local want="$1" host="$2" got="" port="${PROBE_PORT:-8888}"
    shift 2
    got="$(curl -q --noproxy '*' -sf --connect-timeout 2 --max-time 2 "$@" "http://$host:$port/probe" || true)"
    [[ "${got:-blocked}" == "$want" ]] || {
        printf 'Expected %s for %s:%s, got %s\n' "$want" "$host" "$port" "${got:-blocked}" >&2
        return 1
    }
}
for _ in {1..50}; do
    if curl -q --noproxy '*' -fs --max-time 1 http://9.9.9.9:8888/probe >/dev/null &&
        curl -q --noproxy '*' -fs --max-time 1 http://198.51.100.7:9443/probe >/dev/null; then break; fi
    sleep .1
done
check_routes() {
    probe "$1" 2.56.24.1
    probe "$1" '[2001:640::1]'
    probe "${3:-$1}" example.ru --resolve example.ru:8888:9.9.9.9
    probe "$2" 9.9.9.9
    probe "$2" '[2606:4700:4700::1111]'
    probe "$2" example.guru --resolve example.guru:8888:9.9.9.9
}
check_routes direct direct
probe direct 198.51.100.7
PROBE_PORT=9443 probe direct 198.51.100.7
PROBE_PORT=9443 probe direct 9.9.9.9
for name in split full subscription; do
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
    if [[ "$name" == subscription ]]; then
        PROBE_PORT=9443 probe direct 198.51.100.7
        PROBE_PORT=9443 probe blocked 9.9.9.9
        probe blocked 198.51.100.7
    fi
    kill "$pid"; wait "$pid" || true
    echo "sing-box $name: IPv4, IPv6 and domain routing passed"
done

kill "$feed_pid"; wait "$feed_pid" || true
isp ip addr del 198.51.100.7/32 dev lo
[[ -n "$tt_client" ]] || exit 0

# TrustTunnel can write resolver settings. Keep its view of /etc private,
# including symlink targets on hosts using systemd-resolved.
mkdir /run/etc-upper /run/etc-work
mount -t overlay overlay -o lowerdir=/etc,upperdir=/run/etc-upper,workdir=/run/etc-work /etc
mv /etc/resolv.conf /etc/previous-resolv.conf
printf 'nameserver 192.0.2.2\n' >/etc/resolv.conf
ip netns add vpn
vpn() { ip netns exec vpn "$@"; }
isp ip link add direct type veth peer name server netns vpn
isp ip addr add 198.51.100.1/24 dev direct
isp ip link set direct up
isp sysctl -qw net.ipv4.ip_forward=1
vpn ip link set lo up
vpn ip addr add 198.51.100.7/24 dev server
vpn ip link set server up
vpn ip route add default via 198.51.100.1
for addr in "${targets[@]}"; do vpn ip addr add "$addr" dev lo; done
mkdir /run/tunneled
echo vpn > /run/tunneled/probe
ip netns exec vpn python3 -m http.server 8888 -b :: --directory /run/tunneled >/run/http.log 2>&1 &

TT_DIR=/run/tt
mkdir "$TT_DIR"
T_SNI=tt.example.org; TT_IPV6=true; T_USER=main; T_PASS="$(openssl rand -hex 24)"; TT_PORT=8443; HOST=198.51.100.7
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$TT_DIR/key.pem" -out "$TT_DIR/cert.pem" -subj "/CN=$T_SNI" -addext "subjectAltName=DNS:$T_SNI" -days 1 2>/dev/null
tt_credentials_toml "$TT_DIR/credentials.toml"
cat > "$TT_DIR/vpn.toml" <<'EOF'
listen_address = "0.0.0.0:8443"
ipv6_available = true
allow_private_network_connections = false
credentials_file = "/run/tt/credentials.toml"
[listen_protocols.http2]
[forward_protocol]
direct = {}
EOF
cat > "$TT_DIR/hosts.toml" <<'EOF'
[[main_hosts]]
hostname = "tt.example.org"
cert_chain_path = "/run/tt/cert.pem"
private_key_path = "/run/tt/key.pem"
EOF
ip netns exec vpn "$tt_endpoint" "$TT_DIR/vpn.toml" "$TT_DIR/hosts.toml" > /run/endpoint.log 2>&1 &
srvpid=$!
tt_profile main 1 > /run/split.toml
tt_profile main 0 > /run/full.toml
for _ in {1..50}; do
    if [[ -n "$(vpn ss -Htl 'sport = :8443')" ]]; then break; fi
    sleep .1
done
kill -0 "$srvpid"
check_routes direct direct
for name in split full; do
    "$tt_client" --config "/run/$name.toml" > /run/client.log 2>&1 &
    pid=$!
    for _ in {1..120}; do
        if ip route get 9.9.9.9 | grep -F 'dev tun' >/dev/null &&
            curl -q --noproxy '*' -sf --max-time 2 http://9.9.9.9:8888/probe | grep -Fx vpn >/dev/null; then break; fi
        sleep .1
    done
    kill -0 "$pid"
    ip route get 9.9.9.9 | grep -F 'dev tun' >/dev/null
    ip -6 route get 2606:4700:4700::1111 | grep -F 'dev tun' >/dev/null
    if [[ "$name" == split ]]; then check_routes direct vpn vpn
    else check_routes vpn vpn; fi
    kill "$pid"; wait "$pid" || true
    echo "TrustTunnel $name: actual IPv4/IPv6 paths through TUN and ISP passed"
done
