# ---- Connection details of the clients --------------------------------------
# Credentials of client $1 ("main" or an added one). Sets CC_USER (empty with one shared
# Hysteria password), CC_PASS, CC_AUTH (the Hysteria auth string), CC_UUID, CC_CREATED.
client_creds() {
    local i
    CC_USER=""; CC_CREATED=""
    if [[ "$1" == "main" ]]; then
        CC_PASS="${H_PASSWORD}"; CC_UUID="${R_UUID}"
        if [[ "${H_AUTH}" == "userpass" ]]; then CC_USER="main"; fi
    else
        i="$(client_index "$1")"
        [[ -n "${i}" ]] || die "no client $1."
        CC_USER="$1"; CC_PASS="${CL_HPASS[i]}"; CC_UUID="${CL_UUID[i]}"; CC_CREATED="${CL_CREATED[i]}"
    fi
    CC_AUTH="${CC_PASS}"
    if [[ -n "${CC_USER}" ]]; then CC_AUTH="${CC_USER}:${CC_PASS}"; fi
    return 0
}

vless_link() {   # $1 = UUID, $2 = server (default: this node), $3 = link name (default: the node name)
    printf 'vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=%s&pbk=%s&sid=%s&type=tcp#%s' \
        "$1" "${2:-${HOST}}" "${REALITY_PORT}" "${R_SITE}" "${REALITY_FP}" "${R_PUB}" "${R_SID}" "$(url_encode "${3:-${LABEL}}")"
}

# ---- sing-box outbound texts (one template each: the main server and every standby) -----
# $1 = server, $2 = tag, $3 = JSON-escaped Hysteria password.
hy2_outbound_text() {
    [[ -n "$PK_SHA" ]] || return 1
    cat <<EOF
{
  "type": "hysteria2",
  "tag": "$2",
  "server": "$1",
  "server_port": ${HY2_PORT},
  "password": "$3",
  "tls": {
    "enabled": true,
    "server_name": "${HY2_SNI}",
    "insecure": false,
    "certificate_public_key_sha256": ["${PK_SHA}"]
  }
}
EOF
}

# $1 = server, $2 = tag, $3 = UUID.
vless_outbound_text() {
    cat <<EOF
{
  "type": "vless",
  "tag": "$2",
  "server": "$1",
  "server_port": ${REALITY_PORT},
  "uuid": "$3",
  "flow": "xtls-rprx-vision",
  "tls": {
    "enabled": true,
    "server_name": "${R_SITE}",
    "utls": {"enabled": true, "fingerprint": "${REALITY_FP}"},
    "reality": {"enabled": true, "public_key": "${R_PUB}", "short_id": "${R_SID}"}
  }
}
EOF
}

# One entry of the AWG Manager server group (section 6): $1 = server, $2 = tag, $3 = JSON-escaped password.
awg_entry_text() {
    cat <<EOF
  {
    "type": "hysteria2",
    "tag": "$2",
    "server": "$1",
    "server_port": ${HY2_PORT},
    "password": "$3",
    "tls": {
      "enabled": true,
      "server_name": "${HY2_SNI}",
      "certificate_public_key_sha256": ["${PK_SHA}"]
    }
  }
EOF
}

# sing-box urltest group: $1 = tag, the other arguments are the outbound tags it chooses from.
urltest_text() {
    local tag="$1" list="" t interval=3m
    # Shorten failover for active multi-server profiles. Single-server
    # profiles keep the normal check frequency to limit background traffic.
    if (( ${#STANDBY[@]} )); then interval=1m; fi
    shift
    for t in "$@"; do list+="${list:+, }\"${t}\""; done
    cat <<EOF
{
  "type": "urltest",
  "tag": "${tag}",
  "outbounds": [${list}],
  "url": "https://www.gstatic.com/generate_204",
  "interval": "${interval}",
  "tolerance": 50
}
EOF
}

# A JSON array of the objects given as arguments (each one a multi-line text).
json_objects_text() {
    local it first=1
    printf '[\n'
    for it in "$@"; do
        if (( first == 0 )); then printf ',\n'; fi
        first=0
        printf '%s' "$(printf '%s\n' "${it}" | sed 's/^/  /')"
    done
    printf '\n]\n'
}

# The standby outbounds and the urltest group as a JSON array (client file, section 2 and 4).
standby_outbounds_text() {   # $1 = hy2 | reality, $2 = main tag, $3 = JSON-escaped password or UUID
    local i objs=() tags=("$2")
    for (( i = 0; i < ${#STANDBY[@]}; i++ )); do
        tags+=("$2-standby$(( i + 1 ))")
        if [[ "$1" == "hy2" ]]; then objs+=("$(hy2_outbound_text "${STANDBY[i]}" "$2-standby$(( i + 1 ))" "$3")")
        else objs+=("$(vless_outbound_text "${STANDBY[i]}" "$2-standby$(( i + 1 ))" "$3")"); fi
    done
    objs+=("$(urltest_text "Veiltrium-auto-$1" "${tags[@]}")")
    json_objects_text "${objs[@]}"
}
