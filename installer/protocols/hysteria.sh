# Existing Hysteria node from a previous run. Sets H_PASSWORD, H_SNI, H_PORT,
# H_MASQ ("auto" or a URL; empty if none), H_AUTH (password|userpass; empty: a new node).
load_hy2_state() {
    H_PASSWORD=""; H_SNI=""; H_PORT=""; H_MASQ=""; H_AUTH=""; H_STATS_PORT=""; H_STATS_SECRET=""
    [[ "${VT_RECONFIGURE}" != "1" ]] || return 0
    [[ -e "${HY2_STATE}" || -e "${HY2_CONFIG}" ]] || return 0    # a new node
    local damaged=""
    if [[ -s "${HY2_STATE}" ]]; then
        # shellcheck disable=SC1090
        source "${HY2_STATE}"
    fi
    if [[ -z "${H_PASSWORD}" || ! "${H_SNI}" =~ ${DOMAIN_RE} || ! "${H_PORT}" =~ ^[0-9]{1,5}$ ]]; then
        damaged="${HY2_STATE}"
    elif [[ ! -s "${HY2_CERT}" || ! -s "${HY2_KEY}" ]] || \
         [[ "$(openssl x509 -in "${HY2_CERT}" -noout -pubkey 2>/dev/null)" != "$(openssl pkey -in "${HY2_KEY}" -pubout 2>/dev/null)" ]]; then
        damaged="${HY2_CERT} / ${HY2_KEY} (missing or not a pair)"
    fi
    if [[ -n "${damaged}" && ! -e "${CLIENT_FILE}" ]]; then
        damaged=""; H_PASSWORD=""; H_SNI=""; H_PORT=""; H_MASQ=""; H_AUTH=""; H_STATS_PORT=""; H_STATS_SECRET=""   # a first install that never finished: start over
    fi
    if [[ -n "${damaged}" ]]; then
        die "the Hysteria node is damaged (${damaged}); nothing was changed. New password and certificate (clients must be updated): VT_RECONFIGURE=1 bash $0"
    fi
    # Nodes from before 2026-10-09 have no H_MASQ: take what their config.yaml uses
    # ("auto" when it is https://<SNI>), so the first run of this version changes nothing.
    if [[ -z "${H_MASQ}" ]]; then
        local url
        url="$(sed -n "s/^    url: '\(.*\)'\$/\1/p" "${HY2_CONFIG}" 2>/dev/null | head -n 1 || true)"
        if [[ -n "${url}" && "${url}" != "https://${H_SNI}" && "${url}" =~ ${URL_RE} ]]; then H_MASQ="${url}"; fi
    fi
    if [[ "${H_MASQ}" != "auto" && ! "${H_MASQ}" =~ ${URL_RE} ]]; then H_MASQ="auto"; fi
    # Nodes from before 2026-10-13 have one shared password; they move to per-user
    # passwords (userpass) only when the first client is added.
    if [[ -n "${H_PASSWORD}" && "${H_AUTH}" != "userpass" ]]; then H_AUTH="password"; fi
    # Nodes from before the traffic counters have no statistics endpoint (the installer adds it).
    [[ "${H_STATS_PORT}" =~ ^[0-9]{1,5}$ ]] || H_STATS_PORT=""
    [[ "${H_STATS_SECRET}" =~ ^[0-9a-f]{48}$ ]] || H_STATS_SECRET=""
    if [[ -z "${H_STATS_PORT}" || -z "${H_STATS_SECRET}" ]]; then H_STATS_PORT=""; H_STATS_SECRET=""; fi
    return 0
}

# The Hysteria auth string of the main client: the password, or "main:<password>"
# once the node has per-user passwords. Sets HY2_AUTH_MAIN.
set_hy2_auth_main() {
    if [[ "${H_AUTH}" == "userpass" ]]; then HY2_AUTH_MAIN="main:${H_PASSWORD}"; else HY2_AUTH_MAIN="${H_PASSWORD}"; fi
    return 0
}

save_hy2_state() {
    install -m 600 /dev/null "${HY2_STATE}.new"
    printf 'H_PASSWORD=%q\nH_SNI=%q\nH_PORT=%q\nH_MASQ=%q\nH_AUTH=%q\n' \
        "${H_PASSWORD}" "${HY2_SNI}" "${HY2_PORT}" "${H_MASQ}" "${H_AUTH}" > "${HY2_STATE}.new"
    if [[ -n "${H_STATS_PORT}" && -n "${H_STATS_SECRET}" ]]; then
        printf 'H_STATS_PORT=%q\nH_STATS_SECRET=%q\n' "${H_STATS_PORT}" "${H_STATS_SECRET}" >> "${HY2_STATE}.new"
    fi
    mv -f "${HY2_STATE}.new" "${HY2_STATE}"
}

# Hysteria server config ($1 = file) from H_AUTH, H_PASSWORD, the clients, HY2_PORT and
# HY2_MASQ_URL. With one shared password the text is exactly what earlier versions wrote.
hy2_server_yaml() {
    local auth i
    # H_STATS_PORT / H_STATS_SECRET add the traffic statistics API on 127.0.0.1 (Hysteria v2.13.0:
    # GET /traffic with the secret as the Authorization header; ids are the user names, and "user"
    # with the shared-password auth).
    if [[ "${H_AUTH}" == "userpass" ]]; then
        auth="  type: userpass"$'\n'"  userpass:"$'\n'"    main: $(yaml_sq "${H_PASSWORD}")"
        for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
            if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then continue; fi
            auth+=$'\n'"    $(yaml_sq "${CL_NAMES[i]}"): $(yaml_sq "${CL_HPASS[i]}")"
        done
    else
        auth="  type: password"$'\n'"  password: $(yaml_sq "${H_PASSWORD}")"
    fi
    cat > "$1" <<EOF
# veiltrium: Hysteria 2 server
listen: :${HY2_PORT}
tls:
  cert: ${HY2_CERT}
  key: ${HY2_KEY}
auth:
${auth}
masquerade:
  type: proxy
  proxy:
    url: $(yaml_sq "${HY2_MASQ_URL}")
    rewriteHost: true
EOF
    if [[ -n "${H_STATS_PORT}" && -n "${H_STATS_SECRET}" ]]; then
        printf 'trafficStats:\n  listen: 127.0.0.1:%s\n  secret: %s\n' "${H_STATS_PORT}" "$(yaml_sq "${H_STATS_SECRET}")" >> "$1"
    fi
}

# hysteria2:// share link. $1 = user ("" with one shared password), $2 = password,
# $3 = server (default: this node), $4 = link name (default: the node name).
# A user is written as user:password, as the Hysteria URI scheme defines it.
hy2_link() {
    [[ -n "$CERT_SHA" ]] || return 1
    local auth
    auth="$(url_encode "$2")"
    if [[ -n "$1" ]]; then auth="$(url_encode "$1"):${auth}"; fi
    printf 'hysteria2://%s@%s:%s/?sni=%s&insecure=1&pinSHA256=%s&pcs=%s#%s' "${auth}" "${3:-${HOST}}" "${HY2_PORT}" \
        "$(url_encode "${HY2_SNI}")" "${CERT_SHA}" "${CERT_SHA}" "$(url_encode "${4:-${LABEL}}")"
}
