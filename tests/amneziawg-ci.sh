#!/usr/bin/env bash
# The installed service and an isolated client/server test using the upstream
# client, not the server's own profile parser.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
w="$(mktemp -d)"
trap 'rm -rf -- "$w"' EXIT
node=/usr/local/lib/veiltrium/veiltrium-node
systemctl is-active --quiet veiltrium-awg
systemctl is-enabled --quiet veiltrium-awg
[[ "$(systemctl show veiltrium-awg -p User --value)" == veiltrium-awg ]]
pid="$(systemctl show veiltrium-awg -p MainPID --value)"
sudo grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$pid/status"
# Read the entire chain. An early grep exit can give nft SIGPIPE under pipefail.
echo 'Checking service identity, NAT and input isolation'
sudo nft list chain inet veiltrium awg_nat | grep -F 'masquerade' >/dev/null
sudo nft list chain inet veiltrium input | grep -F 'iifname "vtawg0" drop' >/dev/null
for f in /etc/veiltrium/{amneziawg,awg-server}.json /root/veiltrium/client.awg.conf; do
    [[ "$(sudo stat -c '%a %U' "$f")" == '600 root' ]]
done
sudo jq -e '(.peers|keys)==["main"] and (.peers.main | has("private") | not)' /etc/veiltrium/awg-server.json >/dev/null
echo 'Checking readiness and the exported device profiles'
sudo bash ./veiltrium.sh --status --json - | jq -e '
    .amneziawg.ready and .amneziawg.active_peers==1 and .services["veiltrium-awg"]=="active"
    and .amneziawg.mtu>=1280 and .amneziawg.port>=1024 and .routing.requested' >/dev/null
# The runner owns this temporary directory. Only the installer requires root.
# shellcheck disable=SC2024
sudo bash ./veiltrium.sh --show-client main --json - > "$w/client.json"
jq -erj '.amneziawg.config' "$w/client.json" | sudo cmp -s - /root/veiltrium/client.awg.conf
source tests/lib/awg-fixture.sh
if sudo test -s /etc/veiltrium/ru-routes.json; then
    jq -erj '.amneziawg.config_ru' "$w/client.json" | sudo cmp -s - /root/veiltrium/client.awg.ru.conf
    jq -e '.routing.ru_direct and (.amneziawg.ip_list|length)>3000 and
       (.singbox_profile.route.rules|any(has("ip_cidr"))) and
       (.singbox_full.route.rules|all(has("ip_cidr")|not)) and (.trusttunnel.config_ru | contains("exclusions = "))' "$w/client.json" >/dev/null
    policy=/etc/veiltrium/ru-routes.json
else
    jq -e '(.routing.ru_direct|not) and .amneziawg.config_ru==null' "$w/client.json" >/dev/null
    policy="$w/routes.json"
    routing_fixture "$policy"
fi

(cd node && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$w/amneziawg-go" github.com/amnezia-vpn/amneziawg-go/v3)
gh release download v3.1.20260812 --repo amnezia-vpn/amneziawg-tools --pattern ubuntu-22.04-amneziawg-tools.zip --output "$w/awg.zip"
echo "919e9d0a367c7c72f9c16b7d0a9e4840b943628353b2210a33cb4b582785ba56  $w/awg.zip" | sha256sum -c -
unzip -p "$w/awg.zip" '*/awg' > "$w/awg"
unzip -p "$w/awg.zip" '*/awg-quick' > "$w/awg-quick"
chmod 700 "$w/awg" "$w/awg-quick"
sudo unshare --mount --net --pid --fork --mount-proc bash tests/amneziawg-netns.sh \
    "$node" "$w/amneziawg-go" "$w/awg" "$policy"
