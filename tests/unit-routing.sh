#!/usr/bin/env bash
# Exercise generated files and the panel API together, including documents
# larger than the maximum size of one process argument. No host configuration.
set -euo pipefail
cd "$(dirname "$0")/.."
source ./veiltrium.sh
TMPD="$(mktemp -d)"
trap 'rm -rf -- "$TMPD"' EXIT
umask 077

# Free defaults stay put, collisions move only unpinned ports. TCP and UDP
# may share a number. Existing managed sockets must survive a second run.
ss() {
    if [[ "$1" == -Htlpn && "$2" == 'sport = :443' ]]; then
        printf '%s\n' 'LISTEN 0 1 *:443 *:* users:(("web",pid=1,fd=2))'
    elif [[ "$1" == -Htulpn && "$2" == 'sport = :8443' ]]; then
        printf '%s\n' 'LISTEN 0 1 *:8443 *:* users:(("trusttunnel_end",pid=3,fd=4))'
    fi
}
HY2_PORT=443; REALITY_PORT=443; TT_PORT=8443
pick_port HY2_PORT udp hysteria "" ""
[[ "$HY2_PORT" == 443 ]]
pick_port REALITY_PORT tcp xray "" ""
[[ "$REALITY_PORT" -ge 10000 && "$REALITY_PORT" -lt 30000 ]]
pick_port TT_PORT both trusttunnel_end 1 ""
[[ "$TT_PORT" == 8443 ]]
if (REALITY_PORT=443; pick_port REALITY_PORT tcp xray 1 "") >/dev/null 2>&1; then exit 1; fi
if (pick_port TT_PORT both trusttunnel_end 1 "8443") >/dev/null 2>&1; then exit 1; fi
unset -f ss

source tests/lib/awg-fixture.sh
AWG_STATE="$TMPD/amneziawg.json"; AWG_SERVER="$TMPD/server.json"
awg_fixture
CL_NAMES=(bob); CL_STATE=(active); CL_REASON=("")
CL_UUID=(22222222-2222-2222-2222-222222222222)
CL_HPASS=(bobpass); CL_TPASS=(bobtt); CL_CREATED=(2026-10-20)
awg_plan; awg_save; load_awg
[[ "$AWG_LISTEN" == 4500 && "$AWG_LINK_MTU" == 1350 && "$AWG_PEERS" == 2 ]]
VT_ROOT_DIR="$TMPD"; CLIENT_FILE="$TMPD/client.txt"; CLIENT_FILES_DIR="$TMPD/clients"
TT_DIR="$TMPD"; T_SNI=tt.example.org; T_IPV6=false; T_USER=vpn; T_PASS=placeholder
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$TMPD/private.pem" -out "$TMPD/cert.pem" -subj "/CN=$T_SNI" -days 1 2>/dev/null
TT_URL=tt://example; TT_BIN=/nonexistent/tt
HOST=198.51.100.7; PUBLIC_IP="$HOST"; LABEL=Veiltrium
HY2_SNI=hy.example.org; CERT_SHA="$(cert_sha256 "$TMPD/cert.pem")"; PK_SHA="$(cert_pubkey_sha256 "$TMPD/cert.pem")"
H_AUTH=userpass; H_PASSWORD=mainpass; HY2_AUTH_MAIN="main:$H_PASSWORD"; REALITY_PORT=443
R_SITE=site.example.org; R_UUID=11111111-1111-1111-1111-111111111111
R_PUB="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"; R_SID=abcd1234
tt_export_link() { printf 'tt://%s' "$1"; }
traffic_client_json() { echo '{}'; }
traffic_doc() { echo '{"clients":{}}'; }
RU_BYPASS=1; RU_ROUTES="$TMPD/routes.json"
if [[ -n "${VT_TEST_POLICY:-}" ]]; then
    cp "$VT_TEST_POLICY" "$RU_ROUTES"
else
    routing_fixture "$RU_ROUTES"
fi
# A partial or interrupted fetch cannot replace a live routing policy.
(
    mkdir -m 700 "$TMPD/staged"; TMPD="$TMPD/staged"
    source_routes="$RU_ROUTES"; RU_ROUTES="$TMPD/live.json"
    NODE_TOOL=mock_routes
    mock_routes() {
        if [[ "$1" == routes-date ]]; then "$NODE_BIN" "$@"; return; fi
        case "$response" in
            good) cp "$source_routes" "$2" ;;
            bad) printf '{}\n' > "$2" ;;
            interrupted) cp "$source_routes" "$2"; return 1 ;;
            wait) exec sleep 60 ;;
        esac
    }
    response=good
    start_ru_routes
    [[ -n "$RU_PID" && ! -e "$RU_ROUTES" ]]
    finish_ru_routes
    [[ -z "$RU_PID" && "$RU_READY" == 1 && "$(stat -c %a "$RU_ROUTES")" == 600 ]]
    response=bad
    start_ru_routes; finish_ru_routes
    [[ "$RU_READY" == 1 ]]; cmp "$source_routes" "$RU_ROUTES"
    response=wait
    start_ru_routes; stop_pid "$RU_PID"; RU_PID=""
    cmp "$source_routes" "$RU_ROUTES"
    rm -f "$RU_ROUTES"
    response=interrupted
    start_ru_routes; finish_ru_routes
    [[ "$RU_READY" == 0 && ! -e "$RU_ROUTES" ]]
    response=bad
    start_ru_routes; finish_ru_routes
    [[ "$RU_READY" == 0 && -z "$RU_DATE" && ! -e "$RU_ROUTES" ]]
    RU_BYPASS=0
    start_ru_routes; finish_ru_routes
    [[ -z "$RU_PID" ]]
)
load_ru_routes; [[ "$RU_READY" == 1 ]]
write_client_files
base="$TMPD/clients/bob"
source tests/lib/subscriptions.sh
MODE=show-client; JSON_OUT="$TMPD/result.json"
touch "$JSON_OUT"; chmod 644 "$JSON_OUT"
client_json bob tt://bob | json_emit
[[ "$(stat -c %a "$JSON_OUT")" == 600 && "$(stat -c %s "$JSON_OUT")" -gt 131072 ]]
jq -e '.routing.ru_direct and (.amneziawg.ip_list|length)>3000 and
    (.singbox_profile.route.rules|any(has("ip_cidr"))) and (.singbox_full.route.rules|all(has("ip_cidr") | not))
    and .hysteria2.auth=="bob:bobpass" and .vless.outbound.uuid=="22222222-2222-2222-2222-222222222222"' "$JSON_OUT" >/dev/null
for pair in awg.conf:amneziawg.config awg.ru.conf:amneziawg.config_ru tt.toml:trusttunnel.config tt.ru.toml:trusttunnel.config_ru; do
    f="$base.${pair%:*}"; [[ "$(stat -c %a "$f")" == 600 ]]
    jq -erj ".${pair#*:}" "$JSON_OUT" | cmp -s - "$f"
done
jq -e --slurpfile sb "$base.singbox.json" --slurpfile full "$base.singbox.full.json" \
    '.singbox_profile==$sb[0] and .singbox_full==$full[0]' "$JSON_OUT" >/dev/null
for f in "$base.tt.toml" "$base.tt.ru.toml"; do
    grep -Fx 'included_routes = ["0.0.0.0/0", "2000::/3"]' "$f" >/dev/null
done
sed -n 's/^exclusions = //p' "$base.tt.ru.toml" | jq -e --slurpfile r "$RU_ROUTES" '. == $r[0].direct' >/dev/null
if grep -q '^exclusions = ' "$base.tt.toml"; then exit 1; fi
if [[ -n "${VT_TEST_SINGBOX:-}" ]]; then
    "$VT_TEST_SINGBOX" check -c "$base.singbox.json"
    "$VT_TEST_SINGBOX" check -c "$base.singbox.full.json"
fi
if [[ -n "${VT_TEST_TTC:-}" ]]; then
    for f in "$base.tt.toml" "$base.tt.ru.toml"; do
        "$VT_TEST_TTC" --config "$f" --export-deeplink > "$TMPD/tt-link"
        grep -q '^tt://' "$TMPD/tt-link"
    done
fi
printf 'validated %s bytes of client JSON\n' "$(stat -c %s "$JSON_OUT")"
# Changing a device must leave every other file alone, including its timestamp.
# Keep the old file open so a replace cannot reuse its inode.
exec 6<"$base.txt"
CL_NAMES+=(alice); CL_STATE+=(active); CL_REASON+=("")
CL_UUID+=(33333333-3333-3333-3333-333333333333)
CL_HPASS+=(alicepass); CL_TPASS+=(alicett); CL_CREATED+=(2026-10-21)
awg_plan; awg_save; load_awg; write_client_files alice
[[ /proc/self/fd/6 -ef "$base.txt" && -s "$TMPD/clients/alice.awg.ru.conf" ]]
CL_STATE[1]=disabled; CL_REASON[1]=manual
awg_plan; awg_save; load_awg; write_client_files alice
[[ /proc/self/fd/6 -ef "$base.txt" && ! -e "$TMPD/clients/alice.awg.ru.conf" ]]
CL_STATE[1]=active; CL_REASON[1]=""
awg_plan; awg_save; load_awg; write_client_files alice
[[ /proc/self/fd/6 -ef "$base.txt" && -s "$TMPD/clients/alice.awg.ru.conf" ]]
CL_NAMES=(bob); awg_plan; awg_save; load_awg; write_client_files alice
[[ /proc/self/fd/6 -ef "$base.txt" && ! -e "$TMPD/clients/alice.txt" && ! -e "$TMPD/clients/alice.awg.ru.conf" ]]
write_client_files main bob
[[ ! /proc/self/fd/6 -ef "$base.txt" && -s "$base.awg.ru.conf" ]]
exec 6<&-

# Reuse a working TrustTunnel link only if its corresponding credentials,
# address and certificate still match the active client.
(
    tt_export_link() { :; }
    write_client_files bob
    grep -Fx 'tt://bob' "$base.txt" >/dev/null
    CL_TPASS[0]=rotated
    write_client_files bob
    if grep -F 'tt://bob' "$base.txt" >/dev/null || [[ -e "$base.tt.toml" ]]; then exit 1; fi
)

jq '.date="2000-01-01"' "$RU_ROUTES" > "$TMPD/old"
mv "$TMPD/old" "$RU_ROUTES"
load_ru_routes; [[ "$RU_READY" == 0 ]]
write_client_files main
[[ ! -e "$base.awg.ru.conf" && ! -e "$base.singbox.full.json" && ! -e "$base.tt.ru.toml" && ! -e "$TMPD/ru-ip-list.json" ]]
client_json bob tt://bob | jq -e '(.routing.ru_direct | not) and .amneziawg.config_ru==null and .singbox_full==null' >/dev/null
CL_STATE=(disabled); CL_REASON=(manual)
awg_plan; awg_save; load_awg; write_client_files
[[ "$AWG_PEERS" == 1 && ! -e "$base.awg.conf" && ! -e "$base.tt.toml" && ! -e "$base.singbox.json" ]]
client_json bob tt://bob | json_emit
jq -e '.state=="disabled" and .hysteria2==null and .vless==null and .trusttunnel==null and .amneziawg==null' "$JSON_OUT" >/dev/null
if grep -Eq 'bobpass|bobtt|tt://|22222222-' "$JSON_OUT" "$base.txt"; then exit 1; fi
CL_NAMES=(); awg_plan; awg_save; load_awg; write_client_files
[[ ! -e "$base.txt" ]]
echo "Routing, client lifecycle and port selection passed"
