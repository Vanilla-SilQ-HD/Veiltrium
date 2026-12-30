# Reality keys and site from a previous run. Sets R_UUID, R_PRIV, R_PUB, R_SID, R_SITE.
load_reality_state() {
    R_UUID=""; R_PRIV=""; R_PUB=""; R_SID=""; R_SITE=""; R_STATS_PORT=""; R_ADMIN_UUID=""
    if [[ "${VT_RECONFIGURE}" != "1" && -s "${XRAY_STATE}" ]]; then
        # shellcheck disable=SC1090
        source "${XRAY_STATE}"
    fi
    if [[ ! "${R_UUID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ || \
          ! "${R_PRIV}" =~ ^[A-Za-z0-9_-]{43}$ || ! "${R_PUB}" =~ ^[A-Za-z0-9_-]{43}$ || \
          ! "${R_SID}" =~ ^[0-9a-f]{16}$ ]]; then
        if [[ "${VT_RECONFIGURE}" != "1" && -e "${XRAY_STATE}" && -e "${CLIENT_FILE}" ]]; then
            die "${XRAY_STATE} is damaged; nothing was changed. New keys (clients must be updated): VT_RECONFIGURE=1 bash $0"
        fi
        R_UUID=""; R_PRIV=""; R_PUB=""; R_SID=""; R_SITE=""; R_STATS_PORT=""; R_ADMIN_UUID=""
    fi
    [[ -z "${R_SITE}" || "${R_SITE}" =~ ${DOMAIN_RE} ]] || R_SITE=""
    [[ "${R_STATS_PORT}" =~ ^[0-9]{1,5}$ ]] || R_STATS_PORT=""   # empty: a node from before the traffic counters
    [[ "${R_ADMIN_UUID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || R_ADMIN_UUID=""
    return 0
}

load_tt_state() {
    T_USER=""; T_PASS=""; T_SNI=""; T_IPV6=""; T_STATS_PORT=""
    if [[ "${VT_RECONFIGURE}" != "1" && -e "${TT_STATE}" ]]; then
        # shellcheck disable=SC1090
        source "${TT_STATE}"
        if [[ -z "${T_USER}" || -z "${T_PASS}" || ! -s "${TT_DIR}/cert.pem" || ! -s "${TT_DIR}/key.pem" ]] || \
           [[ "$(openssl x509 -in "${TT_DIR}/cert.pem" -noout -pubkey 2>/dev/null)" != "$(openssl pkey -in "${TT_DIR}/key.pem" -pubout 2>/dev/null)" ]]; then
            if [[ -e "${CLIENT_FILE}" ]]; then
                die "the TrustTunnel endpoint is damaged (${TT_STATE}, cert.pem/key.pem); nothing was changed. New credentials: VT_RECONFIGURE=1 bash $0"
            fi
            T_USER=""; T_PASS=""; T_SNI=""; T_IPV6=""; T_STATS_PORT=""   # a first install that never finished: start over
        fi
    fi
    [[ -z "${T_SNI}" || "${T_SNI}" =~ ${DOMAIN_RE} ]] || T_SNI=""
    [[ "${T_STATS_PORT}" =~ ^[0-9]{1,5}$ ]] || T_STATS_PORT=""   # empty: a node from before the traffic counters
    return 0
}

# Key for the home-network probe results; created once, never shown in a report.
load_probe_env() {
    PROBE_KEY=""; PROBE_SERVER=""
    if [[ -s "${PROBE_ENV}" ]]; then
        # shellcheck disable=SC1090
        source "${PROBE_ENV}"
    fi
    [[ "${PROBE_KEY}" =~ ^[0-9a-f]{64}$ ]] || PROBE_KEY=""
    return 0
}

# The Reality and TrustTunnel ports of an existing node are kept on a re-run unless
# REALITY_PORT / TT_PORT are given explicitly (the Hysteria port is kept via node.env).
# They are read from the running configs, so nothing new is stored.
load_ports() {
    local p
    if [[ -z "${REALITY_PORT_GIVEN}" && -s "${XRAY_DIR}/config.json" ]]; then
        p="$(sed -n 's/^    "port": \([0-9]\{1,5\}\),$/\1/p' "${XRAY_DIR}/config.json" | head -n 1 || true)"
        if [[ -n "${p}" ]]; then REALITY_PORT="${p}"; fi
    fi
    if [[ -z "${TT_PORT_GIVEN}" && -s "${TT_DIR}/vpn.toml" ]]; then
        p="$(sed -n 's/^listen_address = "0\.0\.0\.0:\([0-9]\{1,5\}\)"$/\1/p' "${TT_DIR}/vpn.toml" | head -n 1 || true)"
        if [[ -n "${p}" ]]; then TT_PORT="${p}"; fi
    fi
    if [[ -z "${PANEL_PORT_GIVEN}" && -s /etc/systemd/system/veiltrium-panel.service ]]; then
        p="$(sed -n 's/^ExecStart=.* --listen 127\.0\.0\.1:\([0-9]\{1,5\}\) .*$/\1/p' /etc/systemd/system/veiltrium-panel.service | head -n 1 || true)"
        if [[ -n "${p}" ]]; then PANEL_PORT="${p}"; fi
    fi
    return 0
}

# Reality candidates: explicit setting (saved), else the saved list, else the built-in one.
load_candidates() {
    local list="" s
    if [[ "${REALITY_CANDIDATES}" == "default" ]]; then
        CAND_SOURCE="default"; list="${DEFAULT_CANDIDATES}"
    elif [[ -n "${REALITY_CANDIDATES}" ]]; then
        CAND_SOURCE="explicit"; list="${REALITY_CANDIDATES}"
    elif [[ -s "${CANDIDATES_FILE}" ]]; then
        CAND_SOURCE="saved"; list="$(grep -vE '^[[:space:]]*(#|$)' "${CANDIDATES_FILE}" | tr '\n' ' ' || true)"
    else
        CAND_SOURCE="default"; list="${DEFAULT_CANDIDATES}"
    fi
    read -r -a CAND_LIST <<<"${list}"
    (( ${#CAND_LIST[@]} )) || die "the Reality candidate list is empty."
    for s in "${CAND_LIST[@]}"; do
        [[ "${s}" =~ ${DOMAIN_RE} ]] || die "the Reality candidate list contains something that is not a domain name: ${s}"
    done
}

save_candidates() {
    if [[ "${CAND_SOURCE}" == "explicit" ]]; then
        install -d -m 700 "${SCANNER_DIR}"
        printf '# veiltrium: Reality mask site candidates (REALITY_CANDIDATES), one per line\n%s\n' \
            "$(printf '%s\n' "${CAND_LIST[@]}")" > "${CANDIDATES_FILE}.new"
        chmod 600 "${CANDIDATES_FILE}.new"
        mv -f "${CANDIDATES_FILE}.new" "${CANDIDATES_FILE}"
    elif [[ "${REALITY_CANDIDATES}" == "default" ]]; then
        rm -f "${CANDIDATES_FILE}"
    fi
    return 0
}

# $1 = variable, $2 = socket families, $3 = managed process (Linux comm),
# $4 = fixed by user/state, $5 = other protocol ports in the same family.
pick_port() {
    local var="$1" family="$2" owner="$3" fixed="$4" reserved=" $5 "
    local port="${!var}" opts listeners l conflict attempt
    case "${family}" in tcp) opts=-Htlpn ;; udp) opts=-Hulpn ;; both) opts=-Htulpn ;; *) return 1 ;; esac
    for (( attempt=0; attempt<64; attempt++ )); do
        conflict=""
        if [[ "${reserved}" == *" ${port} "* ]]; then conflict="another configured service"; fi
        listeners="$(ss "${opts}" "sport = :${port}")" || die "Cannot check listening sockets for ${var}."
        while IFS= read -r l; do
            if [[ -n "${l}" && ( "${l}" != *"\"${owner}\""* || -z "${fixed}" ) ]]; then conflict="a running process"; fi
        done <<<"${listeners}"
        if [[ -z "${conflict}" ]]; then
            if (( attempt )); then info "${var}=${!var} is busy. Selected free port ${port}."; fi
            printf -v "${var}" '%s' "${port}"
            return 0
        fi
        if [[ -n "${fixed}" ]]; then die "${var}=${port} conflicts with ${conflict}. Free it or choose a different port."; fi
        port=$(( 10000 + RANDOM % 20000 ))
    done
    die "Cannot find a free port. Set ${var} explicitly."
}
