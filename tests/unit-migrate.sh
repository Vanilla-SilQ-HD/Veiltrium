#!/usr/bin/env bash
# Unit tests for moving a node (--export / --import): the round trip, a wrong passphrase,
# damaged and hostile archives, hostile state files, and the identity rule. No network, no
# root, no servers: the state lives in temporary directories (the path variables of
# veiltrium.sh are pointed at them).
# shellcheck disable=SC2034,SC2046,SC2164
set -u
cd "$(dirname "$0")/.."
# shellcheck source=../veiltrium.sh
source ./veiltrium.sh
set +eE
trap - ERR

FAIL=0
check() {   # got, want, name
    if [[ "$1" == "$2" ]]; then echo "ok   $3"; else echo "FAIL $3: got '$1', want '$2'"; FAIL=1; fi
}
T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT
PASS="correct horse battery staple"

setpaths() {   # $1 = root of one imaginary server
    HY2_DIR="$1/etc/hysteria"; HY2_CONFIG="${HY2_DIR}/config.yaml"; HY2_CERT="${HY2_DIR}/server.crt"
    HY2_KEY="${HY2_DIR}/server.key"; HY2_STATE="${HY2_DIR}/node.env"
    XRAY_DIR="$1/usr/local/etc/xray"; XRAY_STATE="${XRAY_DIR}/reality.env"
    TT_DIR="$1/etc/trusttunnel"; TT_STATE="${TT_DIR}/node.env"
    SCANNER_DIR="$1/etc/veiltrium"; CANDIDATES_FILE="${SCANNER_DIR}/reality-candidates"
    SUB_DIR="$1/var/lib/veiltrium-feeds"; SUB_CONFIG="$SCANNER_DIR/feeds.conf"; SUB_GRANTS="$SCANNER_DIR/feeds"
    AWG_STATE="${SCANNER_DIR}/amneziawg.json"; AWG_SERVER="${SCANNER_DIR}/awg-server.json"
    PROBE_ENV="${SCANNER_DIR}/probe.env"; NODE_ENV="${SCANNER_DIR}/node.env"; CLIENTS_DIR="${SCANNER_DIR}/clients"
}

a48="$(printf 'a%.0s' {1..48})"; b48="$(printf 'b%.0s' {1..48})"; c48="$(printf 'c%.0s' {1..48})"
key43="$(printf 'K%.0s' {1..43})"; pub43="$(printf 'P%.0s' {1..43})"
newcert() {   # $1 = cert, $2 = key, $3 = name
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout "$2" -out "$1" -days 30 \
        -subj "/CN=$3" -addext "subjectAltName=DNS:$3" >/dev/null 2>&1
}

# A whole node, written with the installer's own save functions where there are any.
mknode() {   # $1 = root, $2 = Hysteria password
    setpaths "$1"
    install -d -m 700 "${HY2_DIR}" "${XRAY_DIR}" "${TT_DIR}" "${SCANNER_DIR}" "${CLIENTS_DIR}"
    H_PASSWORD="$2"; HY2_SNI="www.sony.com"; HY2_PORT=443; H_MASQ="https://www.sony.com/page?x=1&y=2"; H_AUTH=userpass
    H_STATS_PORT=34567; H_STATS_SECRET="$(printf 'd%.0s' {1..48})"; R_STATS_PORT=34568
    save_hy2_state
    newcert "${HY2_CERT}" "${HY2_KEY}" www.sony.com
    R_UUID="11111111-2222-4333-8444-555555555551"; R_PRIV="${key43}"; R_PUB="${pub43}"; R_SID="0123456789abcdef"; R_SITE="www.amazon.com"
    R_ADMIN_UUID="11111111-2222-4333-8444-555555555559"
    save_reality_state
    T_USER="u1234abcd"; T_PASS="${c48}"; T_SNI="www.nvidia.com"; TT_IPV6=false
    printf 'T_USER=%q\nT_PASS=%q\nT_SNI=%q\nT_IPV6=%q\nT_STATS_PORT=%q\n' "${T_USER}" "${T_PASS}" "${T_SNI}" "${TT_IPV6}" 34569 > "${TT_STATE}"
    newcert "${TT_DIR}/cert.pem" "${TT_DIR}/key.pem" www.nvidia.com
    N_NAME=PL; GLOBALPING=1; N_STANDBY="8.8.8.8,1.1.1.1"; save_node_name 1
    printf 'PROBE_KEY=%q\nPROBE_SERVER=%q\n' "$(printf 'd%.0s' {1..64})" "192.0.2.10" > "${PROBE_ENV}"
    printf '# veiltrium: Reality mask site candidates (REALITY_CANDIDATES), one per line\nwww.yahoo.com\nwww.sony.com\n' > "${CANDIDATES_FILE}"
    write_client_env "${CLIENTS_DIR}/anna.env" anna 11111111-2222-4333-8444-555555555552 "${a48}" "${b48}" 2026-10-13
    write_client_env "${CLIENTS_DIR}/bob_2.env" bob_2 11111111-2222-4333-8444-555555555553 "${b48}" "${a48}" '?' 50000000000 2027-01-31 monthly disabled quota
    PUBLIC_IP="192.0.2.10"; REALITY_PORT=443; TT_PORT=8443
}

# Runs a command in a subshell; sets RC and OUT (the log of the run).
try() { ( "$@" ) > "${T}/out.txt" 2>&1; RC=$?; OUT="$(cat "${T}/out.txt")"; }

# ---- the state files the installer writes pass the validator -------------------------
mknode "${T}/src" "${a48}"
check "$(env_file_ok "${HY2_STATE}" "H_PASSWORD H_SNI H_PORT" "H_MASQ H_AUTH H_STATS_PORT H_STATS_SECRET"; echo $?)" 0 "validator: the Hysteria state with a URL (printf %q escapes) and the counters passes"
check "$(grep -c '\\' "${HY2_STATE}")" 1 "the saved masquerade URL really contains escapes"
check "$(grep -c '^H_STATS_PORT=34567$' "${HY2_STATE}")" 1 "the state files written by the installer carry the counter keys (Hysteria)"
check "$(env_file_ok "${XRAY_STATE}" "R_UUID R_PRIV R_PUB R_SID R_SITE" "R_STATS_PORT R_ADMIN_UUID"; echo $?)" 0 "validator: reality.env (with the counter port and the panel profile) passes"
check "$(grep -c '^R_ADMIN_UUID=11111111-2222-4333-8444-555555555559$' "${XRAY_STATE}")" 1 "reality.env carries the panel profile"
check "$(env_file_ok "${TT_STATE}" "T_USER T_PASS T_SNI" "T_IPV6 T_STATS_PORT"; echo $?)" 0 "validator: the TrustTunnel state (with the counter port) passes"
# state files from before the counters (no such keys) still pass: old exports import
printf 'H_PASSWORD=%s\nH_SNI=www.sony.com\nH_PORT=443\nH_MASQ=auto\nH_AUTH=userpass\n' "${a48}" > "${T}/old-h.env"
check "$(env_file_ok "${T}/old-h.env" "H_PASSWORD H_SNI H_PORT" "H_MASQ H_AUTH H_STATS_PORT H_STATS_SECRET"; echo $?)" 0 "validator: an old Hysteria state without counters passes"
printf 'R_UUID=11111111-2222-4333-8444-555555555551\nR_PRIV=%s\nR_PUB=%s\nR_SID=0123456789abcdef\nR_SITE=www.amazon.com\n' "${key43}" "${pub43}" > "${T}/old-r.env"
check "$(env_file_ok "${T}/old-r.env" "R_UUID R_PRIV R_PUB R_SID R_SITE" "R_STATS_PORT"; echo $?)" 0 "validator: an old reality.env without the counter port passes"
printf 'T_USER=u1234abcd\nT_PASS=%s\nT_SNI=www.nvidia.com\nT_IPV6=false\n' "${c48}" > "${T}/old-t.env"
check "$(env_file_ok "${T}/old-t.env" "T_USER T_PASS T_SNI" "T_IPV6 T_STATS_PORT"; echo $?)" 0 "validator: an old TrustTunnel state without the counter port passes"
for v in "H_STATS_PORT=80" "H_STATS_PORT=65536" "H_STATS_PORT=abc" "H_STATS_PORT=\$(id)" "H_STATS_SECRET=short" "H_STATS_SECRET=\$(id)" "H_STATS_PORT=34567;id"; do
    printf 'H_PASSWORD=%s\nH_SNI=www.sony.com\nH_PORT=443\n%s\n' "${a48}" "${v}" > "${T}/bad-h.env"
    if env_file_ok "${T}/bad-h.env" "H_PASSWORD H_SNI H_PORT" "H_MASQ H_AUTH H_STATS_PORT H_STATS_SECRET"; then r=accepted; else r=refused; fi
    check "${r}" refused "validator refuses ${v}"
done
for v in "R_STATS_PORT=0" "R_STATS_PORT=1023" "R_STATS_PORT=70000" "R_STATS_PORT=\`id\`" "R_ADMIN_UUID=main" "R_ADMIN_UUID=\$(id)" \
         "R_ADMIN_UUID=11111111-2222-4333-8444-55555555555"; do
    { cat "${T}/old-r.env"; printf '%s\n' "${v}"; } > "${T}/bad-r.env"
    if env_file_ok "${T}/bad-r.env" "R_UUID R_PRIV R_PUB R_SID R_SITE" "R_STATS_PORT R_ADMIN_UUID"; then r=accepted; else r=refused; fi
    check "${r}" refused "validator refuses ${v}"
done
for v in "T_STATS_PORT=99999" "T_STATS_PORT=-1" "T_STATS_PORT=1 2"; do
    { cat "${T}/old-t.env"; printf '%s\n' "${v}"; } > "${T}/bad-t.env"
    if env_file_ok "${T}/bad-t.env" "T_USER T_PASS T_SNI" "T_IPV6 T_STATS_PORT"; then r=accepted; else r=refused; fi
    check "${r}" refused "validator refuses ${v}"
done
# a counter key in a file that has no such key is refused
{ cat "${T}/old-r.env"; printf 'H_STATS_PORT=34567\n'; } > "${T}/bad-r.env"
if env_file_ok "${T}/bad-r.env" "R_UUID R_PRIV R_PUB R_SID R_SITE" "R_STATS_PORT"; then r=accepted; else r=refused; fi
check "${r}" refused "validator refuses a Hysteria counter key in reality.env"
check "$(env_file_ok "${NODE_ENV}" "" "N_NAME N_GLOBALPING N_STANDBY N_PANEL_VPN"; echo $?)" 0 "validator: the node file with its comment and the standby list passes"
check "$(grep -c '^N_PANEL_VPN=1$' "${NODE_ENV}")" 1 "save_node_name writes the panel-through-VPN choice (default on)"
printf 'N_PANEL_VPN=2\n' > "${T}/bad-n.env"
if env_file_ok "${T}/bad-n.env" "" "N_PANEL_VPN"; then r=accepted; else r=refused; fi
check "${r}" refused "validator refuses N_PANEL_VPN=2"
check "$(grep -cF 'N_STANDBY=8.8.8.8\,1.1.1.1' "${NODE_ENV}")" 1 "save_node_name writes the standby list (comma escaped by printf %q)"
badnode() {   # name, N_STANDBY value as written to node.env
    printf 'N_GLOBALPING=1\nN_STANDBY=%s\n' "$2" > "${T}/bad-n.env"
    if env_file_ok "${T}/bad-n.env" "" "N_NAME N_GLOBALPING N_STANDBY N_PANEL_VPN"; then check accepted refused "validator refuses $1"; else check refused refused "validator refuses $1"; fi
}
printf 'N_STANDBY=9.9.9.9\n' > "${T}/ok-n.env"
check "$(env_file_ok "${T}/ok-n.env" "" "N_STANDBY"; echo $?)" 0 "validator: a single standby address passes"
badnode "a standby list of four" '8.8.8.8\,1.1.1.1\,9.9.9.9\,4.4.4.4'
badnode "a private standby address" '10.0.0.1'
badnode "a repeated standby address" '8.8.8.8\,8.8.8.8'
badnode "a hostname as standby" 'evil.example'
badnode "a command after a semicolon" '8.8.8.8;id'
badnode "a command substitution" '$(id)'
badnode "an empty list entry" '8.8.8.8\,\,1.1.1.1'
badnode "the word none (never saved)" 'none'
check "$(env_file_ok "${CLIENTS_DIR}/bob_2.env" "C_NAME C_UUID C_HY2_PASS C_TT_PASS" "C_CREATED C_LIMIT C_EXPIRES C_RESET C_STATE C_REASON"; echo $?)" 0 "validator: a client file with limits and a disabled state passes"
check "$(env_file_ok "${CLIENTS_DIR}/anna.env" "C_NAME C_UUID C_HY2_PASS C_TT_PASS" "C_CREATED C_LIMIT C_EXPIRES C_RESET C_STATE C_REASON"; echo $?)" 0 "validator: a client file without limits passes"

bad() {   # name, content (a state file that must be refused)
    printf '%b' "$2" > "${T}/bad.env"
    if env_file_ok "${T}/bad.env" "H_PASSWORD H_SNI H_PORT" "H_MASQ H_AUTH H_STATS_PORT H_STATS_SECRET"; then check accepted refused "validator refuses $1"; else check refused refused "validator refuses $1"; fi
}
good_head="H_PASSWORD=${a48}\nH_SNI=www.sony.com\nH_PORT=443\n"
bad "a command substitution in a value" "${good_head}H_MASQ=\$(id)\n"
bad "backticks in a value" "${good_head}H_MASQ=\`id\`\n"
bad "a command after a semicolon" "${good_head}H_AUTH=userpass;id\n"
bad "a second command line" "${good_head}id\n"
bad "a quoted value with a substitution" "${good_head}H_MASQ=\"\$(id)\"\n"
bad "\$'...' quoting" "${good_head}H_MASQ=\$'a'\n"
bad "an unescaped space" "${good_head}H_MASQ=https://a.example x\n"
bad "an escaped dollar sign (not a valid URL)" "${good_head}H_MASQ=https://a.example/\\\\\$x\n"
bad "an unknown key" "${good_head}PATH=/tmp\n"
bad "a repeated key" "${good_head}H_PORT=444\n"
bad "a missing key" "H_PASSWORD=${a48}\nH_SNI=www.sony.com\n"
bad "a bad value (port)" "H_PASSWORD=${a48}\nH_SNI=www.sony.com\nH_PORT=99999\n"
bad "a bad value (password)" "H_PASSWORD=short\nH_SNI=www.sony.com\nH_PORT=443\n"
bad "a carriage return" "${good_head}H_AUTH=userpass\r\n"
bad "a comment with a command" "${good_head}# veiltrium: \$(id)\n"
bad "an empty file" ""

# ---- round trip ---------------------------------------------------------------------
export VT_EXPORT_PASSPHRASE="${PASS}"
mkdir -p "${T}/w1"
mkdir -p "$SUB_DIR" "$SUB_GRANTS"
printf '%064d singbox\n' 0 > "$SUB_GRANTS/main"
echo 'sub.example.org 9443 /path/to/cert /path/to/key' > "$SUB_CONFIG"
TMPD="${T}/w1"; try export_node "${T}/node.vt"
check "${RC}" 0 "export: succeeds"
check "$(stat -c %a "${T}/node.vt")" 600 "export: the file is mode 600"
check "$(grep -c "${a48}" "${T}/node.vt")" 0 "export: no secret in clear text in the file"
check "$([[ "$(head -c 8 "${T}/node.vt")" == "Salted__" ]] && echo yes)" yes "export: pure openssl output (Salted__ header)"
check "$([[ -e "${T}/w1/export" || -e "${T}/w1/export.tar" ]] && echo left || echo clean)" clean "export: the staging files are removed"
case "${OUT}" in *"--import"*"NEW_IP"*|*"--import /root/node.vt"*) r=ok ;; *) r=missing ;; esac
check "${r}" ok "export: tells the next step"
try export_node "${T}/node.vt"
check "${RC}" 1 "export: refuses to overwrite an existing file"
TMPD="${T}/w1"; VT_EXPORT_PASSPHRASE="short" try export_node "${T}/other.vt"
check "$([[ ${RC} -ne 0 && ! -e "${T}/other.vt" ]] && echo refused)" refused "export: a passphrase under 12 characters is refused"
export VT_EXPORT_PASSPHRASE="${PASS}"
( setpaths "${T}/empty"; TMPD="${T}/w1"; export_node "${T}/none.vt" ) > "${T}/out.txt" 2>&1; RC=$?
check "$([[ ${RC} -ne 0 && ! -e "${T}/none.vt" ]] && echo refused)" refused "export: refuses when there is no node"

export VT_IMPORT_PASSPHRASE="${PASS}"
imp_run() {   # $1 = target root, $2 = file -> prints state of the run
    setpaths "$1"; REALITY_PORT_GIVEN=""; TT_PORT_GIVEN=""; REALITY_ENABLE_GIVEN=""; TT_ENABLE_GIVEN=""
    REALITY_PORT=443; TT_PORT=8443; REALITY_ENABLE=1; TT_ENABLE=1
    TMPD="${T}/w2"; rm -rf "${TMPD}"; mkdir -p "${TMPD}"
    import_node "$2"
    echo "FRESH=${IMPORT_FRESH} IMPORTED=${IMPORTED} OLD=${IMPORT_OLD_IP} RP=${REALITY_PORT} TP=${TT_PORT} RE=${REALITY_ENABLE} TE=${TT_ENABLE}"
}
try imp_run "${T}/dst" "${T}/node.vt"
check "${RC}" 0 "import onto an empty server: succeeds"
check "$(printf '%s\n' "${OUT}" | grep '^FRESH=')" "FRESH=1 IMPORTED=1 OLD=192.0.2.10 RP=443 TP=8443 RE=1 TE=1" "import: a new server, old address and ports noted"
same=1
for f in etc/hysteria/node.env etc/hysteria/server.crt etc/hysteria/server.key usr/local/etc/xray/reality.env etc/trusttunnel/node.env \
         etc/trusttunnel/cert.pem etc/trusttunnel/key.pem etc/veiltrium/probe.env etc/veiltrium/reality-candidates \
         etc/veiltrium/clients/anna.env etc/veiltrium/clients/bob_2.env; do
    cmp -s "${T}/src/${f}" "${T}/dst/${f}" || { same=0; echo "differs: ${f}"; }
done
check "${same}" 1 "round trip: every secret and name is identical"
check "$(grep -c '^N_NAME=' "${T}/dst/etc/veiltrium/node.env")" 0 "round trip: N_NAME is dropped (the country is detected again)"
check "$(grep -c '^N_GLOBALPING=1' "${T}/dst/etc/veiltrium/node.env")" 1 "round trip: the Globalping choice is kept"
check "$(grep -cF 'N_STANDBY=8.8.8.8\,1.1.1.1' "${T}/dst/etc/veiltrium/node.env")" 1 "round trip: the standby list is kept"
check "$(stat -c %a "${T}/dst/etc/hysteria/server.key")" 600 "round trip: before the hysteria group exists the key is root-only"
check "$(ls "${T}/dst/etc/veiltrium" | tr '\n' ' ')" "clients node.env probe.env reality-candidates " "round trip: nothing else is placed (no panel password, no scanner list)"
check "$(ls -A "${T}/w2")" "" "import: the temporary files are removed"
# the placed files load with the installer's own loaders
( setpaths "${T}/dst"; VT_RECONFIGURE=0; CLIENT_FILE="${T}/none"; load_reality_state; load_hy2_state; load_tt_state; load_clients
  echo "${R_UUID} ${H_PASSWORD} ${H_SNI} ${H_PORT} ${T_USER} ${T_SNI} ${CL_NAMES[*]} ${H_MASQ}" ) > "${T}/out.txt" 2>&1
check "$(cat "${T}/out.txt")" "11111111-2222-4333-8444-555555555551 ${a48} www.sony.com 443 u1234abcd www.nvidia.com anna bob_2 https://www.sony.com/page?x=1&y=2" "the imported state loads with the installer's loaders"
( setpaths "${T}/dst"; load_clients; echo "${CL_LIMIT[0]}|${CL_STATE[0]}|${CL_LIMIT[1]}|${CL_EXPIRES[1]}|${CL_RESET[1]}|${CL_STATE[1]}|${CL_REASON[1]}" ) > "${T}/out.txt" 2>&1
check "$(cat "${T}/out.txt")" "|active|50000000000|2027-01-31|monthly|disabled|quota" "round trip: limits, expiry, reset and the disabled state survive the move"
check "${EXPORT_ITER}" 600000 "the first export/import round trip uses the production PBKDF2 cost"
# Only the remaining fixtures use a cheaper KDF; the production default above is untouched.
mv "${T}/node.vt" "${T}/node-production.vt"
EXPORT_ITER=1000
setpaths "${T}/src"
try export_node "${T}/node.vt"
check "${RC}" 0 "test archives after the production round trip use a cheaper PBKDF2 cost"

# explicit settings win over the old node's ports and switches
imp_given() {
    setpaths "${T}/dst2"; REALITY_PORT_GIVEN=1; TT_PORT_GIVEN=1; REALITY_ENABLE_GIVEN=1; TT_ENABLE_GIVEN=1
    REALITY_PORT=4443; TT_PORT=9443; REALITY_ENABLE=1; TT_ENABLE=1
    TMPD="${T}/w2"; rm -rf "${TMPD}"; mkdir -p "${TMPD}"
    import_node "${T}/node.vt" >/dev/null
    echo "RP=${REALITY_PORT} TP=${TT_PORT}"
}
try imp_given
check "$(printf '%s\n' "${OUT}" | grep '^RP=')" "RP=4443 TP=9443" "import: REALITY_PORT / TT_PORT given explicitly win"

# a node on other ports without TrustTunnel and Reality
mknode "${T}/src2" "${b48}"
rm -rf "${T}/src2/etc/trusttunnel" "${T}/src2/usr/local/etc/xray/reality.env"
REALITY_PORT=8444; TT_PORT=9000
TMPD="${T}/w1"; try export_node "${T}/node2.vt"
check "${RC}" 0 "export: a node without Reality and TrustTunnel"
try imp_run "${T}/dst3" "${T}/node2.vt"
check "$(printf '%s\n' "${OUT}" | grep '^FRESH=')" "FRESH=1 IMPORTED=1 OLD=192.0.2.10 RP=8444 TP=9000 RE=0 TE=0" "import: the old node's ports and switches are applied"

# ---- wrong passphrase, damaged and hostile files ---------------------------------------------
( VT_IMPORT_PASSPHRASE="not the passphrase"; imp_run "${T}/dstw" "${T}/node.vt" ) > "${T}/out.txt" 2>&1; RC=$?
check "$([[ ${RC} -ne 0 && ! -e "${T}/dstw/etc/hysteria/node.env" ]] && echo refused)" refused "wrong passphrase: refused, nothing placed"
case "$(cat "${T}/out.txt")" in *"wrong passphrase or a damaged file"*) r=ok ;; *) r=unclear ;; esac
check "${r}" ok "wrong passphrase: a clear message"
size="$(stat -c %s "${T}/node.vt")"
for off in 40 $((size / 2)) $((size - 5)); do
    cp "${T}/node.vt" "${T}/tamper.vt"
    # Always change the selected byte, including when it was already 0xff.
    byte="$(od -An -tu1 -N1 -j "${off}" "${T}/node.vt")"
    if (( byte == 255 )); then printf '\000'; else printf '\377'; fi \
        | dd of="${T}/tamper.vt" bs=1 seek="${off}" conv=notrunc status=none
    try imp_run "${T}/damaged-${off}" "${T}/tamper.vt"
    check "$([[ ${RC} -ne 0 && ! -e "${T}/damaged-${off}/etc/hysteria/node.env" ]] && echo refused)" refused "tampered ciphertext (byte ${off}): refused, nothing placed"
done
head -c $((size - 100)) "${T}/node.vt" > "${T}/trunc.vt"
try imp_run "${T}/dstt" "${T}/trunc.vt"
check "$([[ ${RC} -ne 0 && ! -e "${T}/dstt/etc/hysteria/node.env" ]] && echo refused)" refused "truncated file: refused"
try imp_run "${T}/dstt" "${T}/does-not-exist.vt"
check "${RC}" 1 "a missing file: refused"
: > "${T}/empty.vt"
try imp_run "${T}/dstt" "${T}/empty.vt"
check "${RC}" 1 "an empty file: refused"

# archives built by hand around the valid tree (the manifest is made right, so only the defect is tested)
setpaths "${T}/src"
mkdir -p "${T}/base"
TMPD="${T}/w1"; mkdir -p "${TMPD}"; VT_PASS="${PASS}"
export_decrypt "${T}/node.vt" "${T}/base.tar"
# Validate the tar boundary directly, independently of encryption and file checksums.
try export_unpack "$T/base.tar" "$T/valid-tree"
check "$RC" 0 "complete export has valid tar end markers"
head -c -1 "$T/base.tar" > "$T/short.tar"
try export_unpack "$T/short.tar" "$T/short-tree"
check "$([[ $RC -ne 0 && ! -e "$T/short-tree" ]] && echo refused)" refused "incomplete tar record rejected before extraction"
cp "$T/base.tar" "$T/tail.tar"
printf 'X' | dd of="$T/tail.tar" bs=1 seek="$(($(stat -c %s "$T/tail.tar") - 1))" conv=notrunc status=none
try export_unpack "$T/tail.tar" "$T/tail-tree"
check "$([[ $RC -ne 0 && ! -e "$T/tail-tree" ]] && echo refused)" refused "nonzero final tar padding rejected before extraction"
tar -xf "${T}/base.tar" -C "${T}/base"
repack() {   # $1 = tree dir, $2 = output; $3.. = extra tar arguments (after the files)
    local tree="$1" out="$2" files
    shift 2
    files="$(cd "${tree}" && find . -type f ! -name MANIFEST | sed 's,^\./,,' | LC_ALL=C sort)"
    ( cd "${tree}" && xargs -d '\n' sha256sum -- <<<"${files}" > MANIFEST )
    # shellcheck disable=SC2046
    ( cd "${tree}" && tar --format=ustar --owner=0 --group=0 -cf "${T}/h.tar" MANIFEST $(printf '%s\n' "${files}") "$@" ) 2>/dev/null
    rm -f "${out}"
    openssl enc -aes-256-cbc -pbkdf2 -iter "${EXPORT_ITER}" -salt -md sha256 -pass fd:3 -in "${T}/h.tar" -out "${out}" 3< <(printf '%s\n' "${PASS}")
}
attack() {   # name, expected message part; tree already prepared in ${T}/evil; $3.. extra tar args
    local name="$1" want="$2"
    shift 2
    repack "${T}/evil" "${T}/evil.vt" "$@"
    try imp_run "${T}/dste" "${T}/evil.vt"
    if [[ ${RC} -ne 0 && ! -e "${T}/dste/etc/hysteria/node.env" && "${OUT}" == *"${want}"* ]]; then check refused refused "refused: ${name}"
    else check "rc=${RC} ${OUT}" "refused with '${want}'" "refused: ${name}"; fi
}
fresh_evil() { rm -rf "${T}/evil" "${T}/dste"; cp -a "${T}/base" "${T}/evil"; rm -f "${T}/evil/MANIFEST"; }

fresh_evil; repack "${T}/evil" "${T}/ok.vt"
try imp_run "${T}/dste_ok" "${T}/ok.vt"
check "${RC}" 0 "control: the hand-made archive of the valid tree is accepted"

fresh_evil; echo x > "${T}/evil/zz"
attack "a path with .. (../x)" "unexpected file name" --transform='s,^zz$,../x,' zz
fresh_evil; echo x > "${T}/evil/zz"
attack "an absolute path" "unexpected file name" -P --transform='s,^zz$,/tmp/x,' zz
fresh_evil; ln -s /etc/passwd "${T}/evil/clients/evil.env"
attack "a symlink named like a client" "not a plain file" clients/evil.env
fresh_evil; ln "${T}/evil/hysteria/node.env" "${T}/evil/clients/hard.env"
attack "a hard link" "not a plain file" clients/hard.env
fresh_evil; echo x > "${T}/evil/extra.txt"
attack "an unknown file name" "unexpected file name" extra.txt
fresh_evil; echo x > "${T}/evil/clients/Bad_Name.env"
attack "a client file whose name breaks CLIENT_RE" "unexpected file name" clients/Bad_Name.env
fresh_evil; mkdir -p "${T}/evil/etc"; echo x > "${T}/evil/etc/passwd"
attack "a file in a folder that is not in the list" "unexpected file name" etc/passwd
fresh_evil; head -c 70000 /dev/zero | tr '\0' 'a' > "${T}/evil/clients/big.env"
attack "an oversized file" "oversized" clients/big.env
fresh_evil; for i in $(seq 1 300); do echo x > "${T}/evil/clients/c${i}.env"; done
attack "more than 300 files" "too many files" $(cd "${T}/evil" && printf 'clients/c%s.env ' $(seq 1 300))
fresh_evil; mkdir -p "${T}/evil/hysteria/sub"
attack "a folder entry" "not a plain file" hysteria/sub
fresh_evil
attack "a file added twice (tar stores the second as a link)" "not a plain file" meta
fresh_evil; : > "${T}/evil/clients/anna.env"; sed -i 's/^C_NAME=anna/C_NAME=bob_2/' "${T}/evil/clients/bob_2.env"
cp "${T}/base/clients/anna.env" "${T}/evil/clients/anna.env"; sed -i 's/^C_NAME=anna/C_NAME=carol/' "${T}/evil/clients/anna.env"
attack "a client file whose C_NAME differs from its file name" "does not match its file name"
fresh_evil; sed -i 's/^C_NAME=anna/C_NAME=Anna/' "${T}/evil/clients/anna.env"
attack "a client name that breaks CLIENT_RE inside the file" "bad clients/anna.env"
fresh_evil; sed -i 's/^C_NAME=bob_2/C_NAME=main/' "${T}/evil/clients/bob_2.env"
attack "a client called main inside a client file" "does not match its file name"
for hostile in 'C_LIMIT=0' 'C_LIMIT=5G' 'C_LIMIT=1000000000000001' 'C_LIMIT=1;id' 'C_LIMIT=$(id)' 'C_EXPIRES=2027-02-30' 'C_EXPIRES=2027-01-31;id' \
               'C_EXPIRES=$(id)' 'C_RESET=hourly' 'C_RESET=none' 'C_RESET=daily;id' 'C_STATE=active' 'C_STATE=disabled;id' 'C_REASON=bored' 'C_REASON=`id`'; do
    fresh_evil; sed -i '/^C_STATE=\|^C_REASON=\|^C_LIMIT=\|^C_EXPIRES=\|^C_RESET=/d' "${T}/evil/clients/bob_2.env"
    printf '%s\n' "${hostile}" >> "${T}/evil/clients/bob_2.env"
    attack "a client file with ${hostile}" "bad clients/bob_2.env"
done
fresh_evil; printf 'C_LIMIT=5\nC_LIMIT=6\n' >> "${T}/evil/clients/anna.env"
attack "a client file with a repeated limit key" "bad clients/anna.env"
fresh_evil; printf 'H_PASSWORD=%s\nH_SNI=www.sony.com\nH_PORT=443\nH_MASQ=$(touch %s/pwned)\n' "${a48}" "${T}" > "${T}/evil/hysteria/node.env"
attack "a state file with \$(...)" "bad hysteria/node.env"
fresh_evil; printf 'R_UUID=11111111-2222-4333-8444-555555555551\nR_PRIV=%s\nR_PUB=%s\nR_SID=0123456789abcdef\nR_SITE=`touch %s/pwned`\n' "${key43}" "${pub43}" "${T}" > "${T}/evil/reality/reality.env"
attack "a state file with backticks" "bad reality/reality.env"
fresh_evil; echo 'T_USER=u;id' >> "${T}/evil/trusttunnel/node.env"
attack "a state file with a semicolon and an extra key" "bad trusttunnel/node.env"
fresh_evil; printf 'junk\n' > "${T}/evil/veiltrium/probe.env"
attack "a state file with a stray line" "bad veiltrium/probe.env"
fresh_evil; printf 'www.yahoo.com; id\n' > "${T}/evil/veiltrium/reality-candidates"
attack "a candidates file with a non-domain" "bad veiltrium/reality-candidates"
fresh_evil; newcert "${T}/evil/hysteria/server.crt" "${T}/other.key" www.sony.com
attack "a certificate that does not match its key" "not a pair"
fresh_evil; newcert "${T}/evil/hysteria/server.crt" "${T}/evil/hysteria/server.key" www.other.example
attack "a certificate for another name than H_SNI" "not a pair"
fresh_evil; echo "not a key" > "${T}/evil/hysteria/server.key"
attack "a key that is not a key" "not a pair"
fresh_evil; sed -i 's/^reality_port=.*/reality_port=99999/' "${T}/evil/meta"
attack "a bad meta" "bad meta"
fresh_evil; sed -i 's/^format=.*/format=other\/1/' "${T}/evil/meta"
attack "another format" "bad meta"
fresh_evil; rm -f "${T}/evil/reality/reality.env"
attack "meta and files disagreeing" "disagree about Reality"

# manifest games on a valid tree
fresh_evil; repack "${T}/evil" "${T}/m.vt"
echo "x" >> "${T}/evil/clients/anna.env"      # the content changes, the manifest stays (it is re-made by repack, so rebuild by hand)
( cd "${T}/evil" && tar --format=ustar --owner=0 --group=0 -cf "${T}/h.tar" MANIFEST $(find . -type f ! -name MANIFEST | sed 's,^\./,,' | sort) )
rm -f "${T}/m.vt"; openssl enc -aes-256-cbc -pbkdf2 -iter "${EXPORT_ITER}" -salt -md sha256 -pass fd:3 -in "${T}/h.tar" -out "${T}/m.vt" 3< <(printf '%s\n' "${PASS}")
try imp_run "${T}/dstm" "${T}/m.vt"
check "$([[ ${RC} -ne 0 && "${OUT}" == *"manifest"* || "${OUT}" == *"checksum mismatch"* || "${OUT}" == *"bad clients"* ]] && echo refused)" refused "a file changed after the manifest was made: refused"
fresh_evil; repack "${T}/evil" "${T}/m.vt"
sed -i '$d' "${T}/evil/MANIFEST"
( cd "${T}/evil" && tar --format=ustar --owner=0 --group=0 -cf "${T}/h.tar" MANIFEST $(find . -type f ! -name MANIFEST | sed 's,^\./,,' | sort) )
rm -f "${T}/m.vt"; openssl enc -aes-256-cbc -pbkdf2 -iter "${EXPORT_ITER}" -salt -md sha256 -pass fd:3 -in "${T}/h.tar" -out "${T}/m.vt" 3< <(printf '%s\n' "${PASS}")
try imp_run "${T}/dstm" "${T}/m.vt"
check "$([[ ${RC} -ne 0 && "${OUT}" == *"manifest does not match"* ]] && echo refused)" refused "a file missing from the manifest: refused"
check "$([[ -e "${T}/pwned" ]] && echo EXECUTED || echo never)" never "nothing from a hostile file was ever executed"

# ---- identity rule -------------------------------------------------------------------------
# the same node already there (a standby copy): allowed, and a removed client is dropped
rm -rf "${T}/stby"; cp -a "${T}/dst" "${T}/stby"
write_client_env "${T}/stby/etc/veiltrium/clients/old.env" old 11111111-2222-4333-8444-555555555559 "${a48}" "${b48}" 2026-10-01
printf 'N_NAME=XX\nN_GLOBALPING=0\n' > "${T}/stby/etc/veiltrium/node.env"
setpaths "$T/stby"
mkdir -p "$SUB_GRANTS" "$SUB_DIR"
printf '%064d singbox\n' 1 > "$SUB_GRANTS/main"
fake_snapshot="$SUB_DIR/$(feed_digest "$(printf '%064d' 1)")"
echo 'synthetic data' > "$fake_snapshot"
try imp_run "${T}/stby" "${T}/node.vt"
check "${RC}" 0 "the same node on this server: allowed"
check "$(test ! -f "$SUB_GRANTS/main" && test ! -f "$fake_snapshot" && echo revoked)" revoked "refreshing a standby revokes its local grants"
check "$(printf '%s\n' "${OUT}" | grep '^FRESH=' | cut -c1-9)" "FRESH=0 I" "the same node: not treated as a fresh server"
check "$(ls "${T}/stby/etc/veiltrium/clients" | tr '\n' ' ')" "anna.env bob_2.env " "the same node: the export's clients replace the old set"
check "$(grep -c '^N_GLOBALPING=1' "${T}/stby/etc/veiltrium/node.env")" 1 "the same node: the exported settings replace the old ones"
# a different node: refused, nothing changed
mknode "${T}/other" "${c48}"
sum_before="$(find "${T}/other" -type f -exec sha256sum {} + | sort | sha256sum)"
try imp_run "${T}/other" "${T}/node.vt"
check "${RC}" 1 "a different node (other Hysteria password): refused"
case "${OUT}" in *"already runs a different node"*) r=ok ;; *) r=unclear ;; esac
check "${r}" ok "a different node: the message says so"
check "$(find "${T}/other" -type f -exec sha256sum {} + | sort | sha256sum)" "${sum_before}" "a different node: nothing was changed"
mknode "${T}/other2" "${a48}"
sed -i 's/^R_UUID=.*/R_UUID=99999999-2222-4333-8444-555555555551/' "${T}/other2/usr/local/etc/xray/reality.env"
try imp_run "${T}/other2" "${T}/node.vt"
check "${RC}" 1 "same Hysteria password but another Reality UUID: refused"
rm -rf "${T}/other3"; setpaths "${T}/other3"; install -d -m 700 "${HY2_DIR}"; : > "${HY2_CONFIG}"
try imp_run "${T}/other3" "${T}/node.vt"
check "${RC}" 1 "leftovers of an unknown Hysteria config: refused"

# Optional protocol state must round-trip with the client roster, including disabled peers.
awg_round_trip() (
    set -e
    source tests/lib/awg-fixture.sh
    RU_BYPASS=1
    mknode "$T/awg-src" "$a48"
    TMPD="$T/awg-w"; mkdir -p "$TMPD"
    load_clients
    awg_fixture
    awg_plan; awg_save
    local original="$AWG_STATE"
    VT_EXPORT_PASSPHRASE="$PASS" export_node "$T/net.vt"
    VT_IMPORT_PASSPHRASE="$PASS" imp_run "$T/awg-dst" "$T/net.vt"
    cmp "$original" "$AWG_STATE"
    jq -e '.clients.bob_2.disabled and (.clients.anna.disabled | not)' "$AWG_STATE" >/dev/null
    grep -Fxq N_RU_BYPASS=1 "$NODE_ENV"
    [[ "$(stat -c %a "$AWG_STATE")" == 600 ]]
    rm -f -- "$CLIENTS_DIR/anna.env"
    if (VT_EXPORT_PASSPHRASE="$PASS" export_node "$T/mismatch.vt"); then return 1; fi
    [[ ! -e "$T/mismatch.vt" ]]
)
if command -v go >/dev/null; then
    try awg_round_trip
    check "$RC" 0 "AmneziaWG: migrate keys, disabled peers and routing, reject inconsistent rosters"
fi

# ---- whitelist ---------------------------------------------------------------------------
for n in meta MANIFEST hysteria/node.env clients/anna.env clients/a_b-1.env; do
    export_name_ok "${n}"; check $? 0 "name allowed: ${n}"
done
for n in ../meta /meta hysteria/ hysteria/config.yaml clients/.env clients/Anna.env clients/main.env clients/a/b.env "clients/a b.env" ./meta ""; do
    export_name_ok "${n}"; check $? 1 "name refused: '${n}'"
done

if (( FAIL )); then echo "UNIT-MIGRATE TESTS FAILED"; exit 1; fi
echo "all migrate unit tests passed"
