# ---- Subscription and sing-box profile of a client ---------------------------------
# True if client $1 is an added client that is disabled (it has no subscription or profile).
client_is_disabled() {
    local i
    i="$(client_index "$1")"
    [[ -n "${i}" && "${CL_STATE[i]:-}" == "disabled" ]]
}

# Raw links for the advanced view. The native Hysteria client checks pinSHA256.
client_sub_links() {
    local i
    client_creds "$1"
    hy2_link "${CC_USER}" "${CC_PASS}"; printf '\n'
    for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
        hy2_link "${CC_USER}" "${CC_PASS}" "${STANDBY[i]}" "${LABEL}-standby$(( i + 1 ))"; printf '\n'
    done
    client_vless_links "$1"
}

# Generic URI importers can ignore the Hysteria pin while accepting insecure=1.
client_vless_links() {
    local i
    client_creds "$1"
    if [[ -n "${R_SITE}" ]]; then
        vless_link "${CC_UUID}"; printf '\n'
        for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
            vless_link "${CC_UUID}" "${STANDBY[i]}" "${LABEL}-standby$(( i + 1 ))"; printf '\n'
        done
    fi
    return 0
}

# The subscription of client $1: the links joined by newlines (no trailing one), base64 on one line.
client_sub_b64() {
    printf '%s' "$(client_vless_links "$1")" | base64 -w0
}

# A complete sing-box profile (phones: TUN inbound) of client $1 as JSON:
# the Hysteria 2 and VLESS Reality outbounds with the standby ones, a urltest group "auto",
# a selector "proxy" (default auto), DNS over HTTPS through the proxy, sniffing and DNS hijack.
client_singbox_profile_json() {
    if (( RU_READY )); then client_singbox_full_json "$1" | singbox_routes
    else client_singbox_full_json "$1"; fi
}

client_singbox_full_json() {
    [[ -n "$PK_SHA" ]] || return 1
    local jauth i objs=() tags=()
    client_creds "$1"
    jauth="$(json_escape "${CC_AUTH}")"
    objs+=("$(hy2_outbound_text "${HOST}" hy2 "${jauth}")"); tags+=(hy2)
    for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
        objs+=("$(hy2_outbound_text "${STANDBY[i]}" "hy2-standby$(( i + 1 ))" "${jauth}")"); tags+=("hy2-standby$(( i + 1 ))")
    done
    if [[ -n "${R_SITE}" ]]; then
        objs+=("$(vless_outbound_text "${HOST}" reality "${CC_UUID}")"); tags+=(reality)
        for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
            objs+=("$(vless_outbound_text "${STANDBY[i]}" "reality-standby$(( i + 1 ))" "${CC_UUID}")"); tags+=("reality-standby$(( i + 1 ))")
        done
    fi
    json_objects_text "${objs[@]}" | jq --argjson group "$(urltest_text auto "${tags[@]}")" '
        {log: {level: "warn"},
         dns: {servers: [{type: "https", tag: "remote", server: "1.1.1.1", detour: "proxy"}], final: "remote"},
         inbounds: [{type: "tun", tag: "tun-in", address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], auto_route: true, strict_route: true}],
         outbounds: (. + [
           $group,
           {type: "selector", tag: "proxy", outbounds: (["auto"] + $group.outbounds), default: "auto"},
           {type: "direct", tag: "direct"}]),
         route: {rules: [{action: "sniff"}, {protocol: "dns", action: "hijack-dns"}, {ip_is_private: true, outbound: "direct"}],
                 final: "proxy", auto_detect_interface: true}}'
}

# Writes $2 (plus $3, a suffix such as a newline) to file $1 (0600) only if it differs.
write_if_changed() {
    if [[ -f "$1" ]] && cmp -s "$1" <(printf '%s%s' "$2" "${3:-}"); then return 0; fi
    install -m 600 /dev/null "$1.new"
    printf '%s%s' "$2" "${3:-}" > "$1.new"
    mv -f "$1.new" "$1"
}

# The subscription ($1.sub) and the sing-box profile ($1.singbox.json) of client $2; a disabled
# client has neither (stale files are removed).
write_client_bundle() {
    if client_is_disabled "$2"; then
        remove_bundles "$1"
        return 0
    fi
    if [[ -n "$R_SITE" ]]; then write_if_changed "$1.sub" "$(client_sub_b64 "$2")"
    else rm -f -- "$1.sub"; fi
    if (( RU_READY )); then
        profile_file "$1.singbox.full.json" client_singbox_full_json "$2"
        profile_file "$1.singbox.json" singbox_routes < "$1.singbox.full.json"
    else
        profile_file "$1.singbox.json" client_singbox_full_json "$2"
        rm -f "$1.singbox.full.json"
    fi
    write_tunnel_profiles "$1" "$2" "${3:-}"
    return 0
}

# The "Phones and apps" section of a client file. $1 = file base path (details file without .txt), $2 = client.
phones_section_text() {
    local files num=7
    if (( ${#STANDBY[@]} )); then num=8; fi   # section 7 is the standby note
    if client_is_disabled "$2"; then
        files="   (This client is disabled: it has no subscription and no sing-box profile.)"
    else
        files="   Files: $1.singbox.json (sing-box profile)."
        if [[ -n "$R_SITE" ]]; then files+=" $1.sub (VLESS only)."; fi
        if (( SUB_ACTIVE )); then files+=$'\n'"   Current subscription and QR: veiltrium subscription $2. Issue or replace: veiltrium subscribe $2 singbox"; fi
        if (( AWG_ACTIVE )); then
            files+=$'\n'"   AmneziaWG 3.1: $1.awg.conf (full tunnel, QR available). One device per client."
        fi
        if [[ -n "${3:-}" && -s "${TT_DIR}/cert.pem" ]]; then files+=$'\n'"   TrustTunnel CLI: $1.tt.toml (full tunnel)."; fi
        if (( RU_READY )); then
            files+=$'\n'"   Direct RU routes (RIPEstat, ${RU_DATE}) in $1.singbox.json. Full tunnel: $1.singbox.full.json."
            if (( AWG_ACTIVE )); then files+=$'\n'"   AmneziaWG desktop: $1.awg.ru.conf (IP ranges only, many routes)."; fi
            if [[ -n "${3:-}" && -s "${TT_DIR}/cert.pem" ]]; then files+=$'\n'"   TrustTunnel CLI with direct RU routes: $1.tt.ru.toml."; fi
            files+=$'\n'"   Direct connections disclose your own IP. Reimport to update routes. Plain links contain no routing policy."
        fi
    fi
    cat <<EOF
${num}) Phones and apps
${files}
   - For Hysteria 2 use the sing-box profile with public key verification.
   - For Hiddify choose Russia and enable the regional direct rule once, then import
     the VLESS or AmneziaWG QR if available. Direct destinations see your real IP.
   - Keenetic router (AWG Manager): VLESS and TrustTunnel by link; Hysteria only as the
     server-group JSON (section 6).
   - If the connection degrades after a few minutes in VPN (TUN) mode on a phone, try the
     app's proxy mode or turn off sniffing.
   - Reality: keep fp=chrome; do not enable TCP Fast Open; do not use fp=random.
EOF
}

# Globals: HOST, HY2_PORT, HY2_SNI, CERT_SHA, PK_SHA, H_AUTH, H_PASSWORD, R_* (R_SITE
# empty: no Reality), REALITY_PORT, REALITY_FP, T_SNI, TT_PORT, LABEL, the clients.
# $1 = client ("main" or an added one), $2 = its tt:// link ("" = none), $3 = its file.
client_details() {
    local name="$1" tt="$2" file="$3" hy_user hy_pass uuid auth jauth reality_text="" tt_text="" foot
    local hy2_obj vless_obj awg_entries hy2_sb_links="" vless_sb_links="" tt_sb_links="" awg_end="" i l
    local phones_text
    i="$(client_index "${name}")"
    if [[ -n "${i}" && "${CL_STATE[i]:-}" == "disabled" ]]; then
        client_disabled_line "${name}" "${CL_REASON[i]}"
        printf '\nThis client is disabled. Enable it before exporting connection details.\n'
        return 0
    fi
    client_creds "${name}"
    hy_user="${CC_USER}"; hy_pass="${CC_PASS}"; uuid="${CC_UUID}"; auth="${CC_AUTH}"
    jauth="$(json_escape "${auth}")"
    hy2_obj="$(hy2_outbound_text "${HOST}" hy2 "${jauth}")"
    awg_entries="$(awg_entry_text "${HOST}" Veiltrium "${jauth}")"
    if (( ${#STANDBY[@]} )); then
        hy2_obj+=$'\n\n'"   Standby servers (same ports and secrets): one outbound each and a urltest group that"$'\n'
        hy2_obj+="   picks the fastest working one (tested every minute). Add all of them:"$'\n'
        hy2_obj+="$(standby_outbounds_text hy2 hy2 "${jauth}")"
        hy2_sb_links=$'\n'"   Standby servers (same ports and secrets):"
        for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
            hy2_sb_links+=$'\n'"$(hy2_link "${hy_user}" "${hy_pass}" "${STANDBY[i]}" "${LABEL}-standby$(( i + 1 ))")"
            awg_entries+=$',\n'"$(awg_entry_text "${STANDBY[i]}" "Veiltrium-standby$(( i + 1 ))" "${jauth}")"
        done
        awg_end=$'\n\n'"----------------------------------------------------------------------"$'\n'
        awg_end+="7) Standby servers: ${STANDBY[*]}"$'\n'
        awg_end+="   They are assumed to be copies of this node (same ports, passwords, keys and certificate"$'\n'
        awg_end+="   fingerprints; deploy them from an export of this node). The links and configs above include"$'\n'
        awg_end+="   them, so clients can switch if ${HOST} is blocked. After adding or removing clients here,"$'\n'
        awg_end+="   export the node again and re-import it on every standby server."
    fi
    if [[ -n "${R_SITE}" ]]; then   # also when the previous settings were restored: the link stays in the file
        vless_obj="$(vless_outbound_text "${HOST}" reality "${uuid}")"
        if (( ${#STANDBY[@]} )); then
            vless_sb_links=$'\n'"   Standby servers (same ports and secrets):"
            for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
                vless_sb_links+=$'\n'"$(vless_link "${uuid}" "${STANDBY[i]}" "${LABEL}-standby$(( i + 1 ))")"
            done
            vless_obj+=$'\n\n'"   Standby servers: one outbound each and a urltest group (tested every minute). Add all of them:"$'\n'
            vless_obj+="$(standby_outbounds_text reality reality "${uuid}")"
        fi
        reality_text="$(cat <<EOF

----------------------------------------------------------------------
VLESS Reality: backup protocol (TCP), masked as ${R_SITE}
Port: ${REALITY_PORT}/TCP. A prober without the key sees the real site ${R_SITE}.
If the site ever changes (--reselect-reality), only sni / server_name changes.

3) VLESS Reality link (v2rayN, Hiddify, NekoBox, v2rayNG, sing-box, AWG Manager):
$(vless_link "${uuid}")${vless_sb_links}

4) VLESS Reality outbound for sing-box (router):
${vless_obj}
EOF
)"
    fi
    if [[ -n "${tt}" ]]; then
        if (( ${#TT_STANDBY_LINKS[@]} )); then
            tt_sb_links=$'\n'"   Standby servers (same ports and secrets):"
            for l in "${TT_STANDBY_LINKS[@]}"; do tt_sb_links+=$'\n'"${l}"; done
        fi
        tt_text="$(cat <<EOF

----------------------------------------------------------------------
TrustTunnel: port ${TT_PORT}/TCP+UDP, hostname ${T_SNI} (self-signed certificate,
embedded in the link; the client checks the server against it)

5) TrustTunnel link (TrustTunnel apps, AWG Manager on the router: HTTP/2 only there):
${tt}${tt_sb_links}
EOF
)"
    fi
    if [[ "${name}" == "main" ]]; then
        foot="$(cat <<EOF
On the server:
  systemctl status hysteria-server xray trusttunnel   service status
  journalctl -u hysteria-server -n 50       Hysteria log
  journalctl -u xray -n 50                  Xray log
  cat ${CLIENT_FILE}                 these details
  bash veiltrium.sh --diagnose     check everything, change nothing
  bash veiltrium.sh --dry-run      would another Reality site be better?
  bash veiltrium.sh --add-client NAME   credentials for one more person or device
  Re-run the script to update or repair the server; the links stay the same.
  VT_RECONFIGURE=1 issues new passwords, keys and certificates (clients must be updated).
EOF
)"
    else
        foot="Revoke this client on the server:  bash veiltrium.sh --remove-client ${name}"
    fi
    phones_text="$(phones_section_text "${file%.txt}" "${name}" "$2")"
    cat <<EOF
Veiltrium connection details: node ${LABEL}, client ${name} ($(date '+%Y-%m-%d %H:%M %Z'))
Keep this secret: the links and configs contain passwords and keys.

Server:   ${HOST}
Port:     ${HY2_PORT}/UDP
Password: ${auth}
SNI:      ${HY2_SNI}  (self-signed certificate, the client checks its fingerprint)
Certificate fingerprint (SHA-256):  ${CERT_SHA}
Public key fingerprint (sing-box, base64):  ${PK_SHA}

1) Hysteria 2 link for the official client only (must verify pinSHA256):
$(hy2_link "${hy_user}" "${hy_pass}")${hy2_sb_links}
   AWG Manager (Keenetic) ignores pinSHA256 in this link and then connects
   WITHOUT checking the certificate. On the router use section 6 instead.

2) Outbound for sing-box (router). No speed is set: sing-box adapts
   by itself (BBR), which is more reliable than a fixed speed.
${hy2_obj}
${reality_text}
${tt_text}

----------------------------------------------------------------------
6) AWG Manager: add Hysteria with key pinning as a server group
   (server group -> sing-box JSON), paste this whole block:
[
${awg_entries}
]${awg_end}

----------------------------------------------------------------------
${phones_text}

----------------------------------------------------------------------
Copy links without any chat app or Markdown in between (it breaks & and _):
  ssh root@${HOST} "grep -m1 '^vless://' ${file}" | Set-Clipboard     (PowerShell)

${foot}
EOF
}

# TrustTunnel links of the standby servers for user $1 (only if it has a link $2): the
# endpoint builds them for the other address. Sets TT_STANDBY_LINKS; a failed export is skipped.
TT_STANDBY_LINKS=()
tt_standby_links() {
    local i l
    TT_STANDBY_LINKS=()
    [[ -n "$2" ]] || return 0
    for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
        l="$(tt_export_link "$1" "${STANDBY[i]}" "${LABEL}-standby$(( i + 1 ))")"
        if [[ -n "${l}" ]]; then TT_STANDBY_LINKS+=("${l}")
        else warn "TrustTunnel link for standby ${STANDBY[i]} (client $1) could not be built; it is left out."; fi
    done
    return 0
}

# Files for one client. Use only a validated name from the installed registry.
write_device_files() {
    local name="$1" f tt="" user="$1"
    if [[ "$name" == main ]]; then
        f="${CLIENT_FILE}"; tt="${TT_URL}"; user="${T_USER}"
    else
        f="${CLIENT_FILES_DIR}/$name.txt"
        if ! client_is_disabled "$name" && [[ -n "${TT_URL}" ]]; then
            tt="$(tt_export_link "$name")"
            # A link saved before a reset or certificate change is obsolete.
            if [[ -z "$tt" && -s "${f%.txt}.tt.toml" ]] && tt_profile "$name" 0 | cmp -s - "${f%.txt}.tt.toml"; then
                tt="$(grep -m1 '^tt://' "$f" 2>/dev/null || true)"
            fi
            if [[ -z "$tt" ]]; then warn "TrustTunnel link unavailable for $name. Re-run the installer to retry."; fi
        fi
    fi
    tt_standby_links "$user" "$tt"
    install -m 600 /dev/null "$f.new"
    client_details "$name" "$tt" "$f" > "$f.new"
    mv -f "$f.new" "$f"
    write_client_bundle "${f%.txt}" "$name" "$tt"
}

# A full install refreshes all profiles. Client changes affect only named
# devices and the main Hysteria login on its first switch to userpass.
write_client_files() {
    local f n
    local -A present=()
    install -d -m 700 "${VT_ROOT_DIR}"
    if (( ${#CL_NAMES[@]} )); then install -d -m 700 "${CLIENT_FILES_DIR}"; fi
    # A missing or expired policy invalidates every direct profile at once.
    if (( $# && ! RU_READY )) && [[ -e "${CLIENT_FILE%.txt}.singbox.full.json" ]]; then set --; fi
    if (( $# )); then
        for n in "$@"; do
            [[ "$n" =~ ${CLIENT_RE} ]] || die "Invalid device name."
            if [[ "$n" == main || -n "$(client_index "$n")" ]]; then
                write_device_files "$n"
            else
                rm -f "${CLIENT_FILES_DIR}/$n.txt"
                remove_bundles "${CLIENT_FILES_DIR}/$n"
            fi
        done
        return 0
    fi
    write_device_files main
    if (( RU_READY && AWG_ACTIVE )); then
        profile_file "${VT_ROOT_DIR}/ru-ip-list.json" amnezia_exclusions
    else
        rm -f "${VT_ROOT_DIR}/ru-ip-list.json"
    fi
    for n in "${CL_NAMES[@]}"; do
        present[$n]=1
        write_device_files "$n"
    done
    for f in "${CLIENT_FILES_DIR}"/*.{txt,sub,singbox.json,singbox.full.json,awg.conf,awg.ru.conf,tt.toml,tt.ru.toml}; do
        [[ -f "$f" ]] || continue
        n="${f##*/}"; n="${n%%.*}"
        if [[ "$n" =~ ${CLIENT_RE} && -z "${present[$n]:-}" ]]; then rm -f "$f"; fi
    done
    return 0
}

# Probe profile of the main client for keenetic-vpn-probe.sh (secret, 0600).
write_probe_profile() {
    install -d -m 700 "${VT_ROOT_DIR}"
    install -m 600 /dev/null "${PROBE_PROFILE}.new"
    {
        printf '# veiltrium probe profile for keenetic-vpn-probe.sh. SECRET: keep it 0600.\n'
        printf 'P_VERSION=1\nP_NAME=%s\nP_SERVER=%s\nP_KEY=%s\n' "${LABEL}" "${PUBLIC_IP}" "${PROBE_KEY}"
        printf 'P_HY2_PORT=%s\nP_HY2_SNI=%s\nP_HY2_PASSWORD=%s\nP_HY2_PIN_SPKI=%s\nP_HY2_PIN_CERT=%s\n' \
            "${HY2_PORT}" "${HY2_SNI}" "${HY2_AUTH_MAIN}" "${PK_SHA}" "${CERT_SHA}"
        if [[ -n "${R_SITE}" ]]; then
            printf 'P_REALITY_PORT=%s\nP_REALITY_SNI=%s\nP_REALITY_UUID=%s\nP_REALITY_PBK=%s\nP_REALITY_SID=%s\nP_REALITY_FP=%s\n' \
                "${REALITY_PORT}" "${R_SITE}" "${R_UUID}" "${R_PUB}" "${R_SID}" "${REALITY_FP}"
        fi
        if [[ -n "${TT_URL}" ]]; then
            printf 'P_TT_PORT=%s\nP_TT_SNI=%s\nP_TT_USER=%s\nP_TT_PASS=%s\nP_TT_CERT_B64=%s\n' \
                "${TT_PORT}" "${T_SNI}" "${T_USER}" "${T_PASS}" "$(base64 -w0 "${TT_DIR}/cert.pem")"
        fi
    } > "${PROBE_PROFILE}.new"
    mv -f "${PROBE_PROFILE}.new" "${PROBE_PROFILE}"
}
