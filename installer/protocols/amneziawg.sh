# ---- AmneziaWG 3.1 ----------------------------------------------------------
# The helper never receives a private key on its command line. The downloaded
# file is verified before execution, including on a fresh encrypted import.
node_tool() {
    local sha target
    [[ -z "${NODE_TOOL}" ]] || return 0
    case "${ARCH}" in
        amd64) sha="${NODE_SHA256_AMD64}" ;;
        arm64) sha="${NODE_SHA256_ARM64}" ;;
        *) die "No node helper for ${ARCH}." ;;
    esac
    if [[ -n "${NODE_BINARY}" ]]; then
        [[ -x "${NODE_BINARY}" && -f "${NODE_BINARY}" ]] || die "NODE_BINARY must be an executable file."
        NODE_TOOL="${NODE_BINARY}"
        warn "Using the explicitly supplied NODE_BINARY development build." >&2
    elif [[ "${sha}" =~ ^[0-9a-f]{64}$ ]]; then
        if [[ -x "${NODE_BIN}" ]] && sha_ok "${NODE_BIN}" "${sha}"; then
            NODE_TOOL="${NODE_BIN}"
        else
            target="${TMPD}/veiltrium-node"
            fetch "https://github.com/Vanilla-SilQ-HD/Veiltrium/releases/download/${PANEL_VERSION}/veiltrium-node-linux-${ARCH}" "${target}" \
                || die "Could not download the Veiltrium node helper."
            sha_ok "${target}" "${sha}" || die "Node helper checksum mismatch."
            chmod 700 "${target}"
            NODE_TOOL="${target}"
        fi
    else
        die "No node helper checksum is pinned for ${ARCH}."
    fi
    [[ "$("${NODE_TOOL}" version)" == "${AWG_VERSION}" ]] || die "Unexpected AmneziaWG version in the node helper."
}

prepare_node() {
    if [[ "${AWG_ENABLE}" == 0 && ! -e "${AWG_STATE}" && "${RU_BYPASS}" == 0 && "$SUB_ACTIVE" == 0 ]]; then return 0; fi
    node_tool
    install -d -m 755 "${PANEL_LIB}"
}

# Only strictly validated network fields may enter the firewall template.
load_awg() {
    local data
    AWG_ACTIVE=0; AWG_LISTEN=""; AWG_LINK_MTU=""; AWG_IPV4=""; AWG_IPV6=""
    AWG_DEV=""; AWG_DEV6=""; AWG_PEERS=0
    if [[ ! -e "${AWG_STATE}" ]]; then return 0; fi
    data="$("${NODE_TOOL:-${NODE_BIN}}" info "${AWG_STATE}")" || die "Cannot validate the saved AmneziaWG settings."
    if [[ "$(jq -r '.enabled' <<<"${data}")" != true ]]; then return 0; fi
    read -r AWG_LISTEN AWG_LINK_MTU AWG_IPV4 AWG_IPV6 AWG_PEERS AWG_DEV AWG_DEV6 \
        < <(jq -r '[.network.port,.network.mtu,.network.ipv4,.network.ipv6,.active,.network.uplink,(.network.uplink6 // "")] | @tsv' <<<"${data}")
    AWG_ACTIVE=1
}

awg_roster() {
    local i
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        printf '%s %s\n' "${CL_NAMES[i]}" "${CL_STATE[i]:-active}"
    done
    return 0
}

awg_plan() {
    install -d -m 700 "${TMPD}/awg"
    awg_roster | "${NODE_TOOL:-${NODE_BIN}}" plan --state "${AWG_STATE}" --out "${TMPD}/awg" "$@"
}

prepare_awg() {
    local wanted="${AWG_ENABLE}" managed=false reserved="${HY2_PORT}" mtu="${AWG_MTU:--1}"
    load_awg
    if [[ -z "${wanted}" ]]; then wanted="${AWG_ACTIVE}"; fi
    if [[ "${wanted}" == 0 && ! -e "${AWG_STATE}" ]]; then return 0; fi
    if [[ "${TT_ENABLE}" == 1 ]]; then reserved+=" ${TT_PORT}"; fi
    if (( AWG_ACTIVE )) && systemctl is-active --quiet veiltrium-awg.service; then managed=true; fi
    if [[ "${mtu}" == auto ]]; then mtu=0; fi
    if ! awg_plan --discover --managed="${managed}" --reserved "${reserved}" --port "${AWG_PORT:-0}" \
        --mtu "${mtu}" --rotate="${VT_RECONFIGURE}" --enabled="$([[ "${wanted}" == 0 ]] && echo false || echo true)"; then
        if [[ "${wanted}" != auto || -e "${AWG_STATE}" || -n "${AWG_PORT}${AWG_MTU}" ]]; then
            die "Cannot safely configure AmneziaWG. Resolve the network conflict or use AWG_ENABLE=0."
        fi
        warn "AmneziaWG auto-setup is unavailable on this host. Other protocols stay enabled."
        return 0
    fi
    # Keep the working AmneziaWG rules while the other protocols are installed.
    # A new node has no such rules yet.
    if (( IMPORT_FRESH == 1 )); then AWG_ACTIVE=0; fi
}

awg_save() {
    local src="${TMPD}/awg"
    install -m 600 "${src}/amneziawg.json" "${AWG_STATE}.new"
    mv -f "${AWG_STATE}.new" "${AWG_STATE}"
    if [[ -s "${src}/server.json" ]]; then
        install -m 600 "${src}/server.json" "${AWG_SERVER}.new"
        mv -f "${AWG_SERVER}.new" "${AWG_SERVER}"
    else
        rm -f "${AWG_SERVER}"
    fi
}

awg_healthy() {
    systemctl is-active --quiet veiltrium-awg.service && [[ -s "${AWG_STATS}" ]] \
        && jq -e --argjson port "${AWG_LISTEN}" --slurpfile srv "${AWG_SERVER}" '
            .port == $port and (.time >= now - 20 and .time <= now + 5)
            and (.clients | keys) == ($srv[0].peers | keys)' "${AWG_STATS}" >/dev/null 2>&1 \
        && ip link show up dev vtawg0 2>/dev/null | grep -F 'vtawg0:' >/dev/null \
        && ss -Hulpn "sport = :${AWG_LISTEN}" 2>/dev/null | grep -F '"veiltrium-node"' >/dev/null
}

awg_service_text() {
    cat <<EOF
# veiltrium: AmneziaWG using the official userspace protocol implementation
[Unit]
Description=Veiltrium AmneziaWG
After=network-online.target nftables.service
Wants=network-online.target
Requires=nftables.service
ConditionPathExists=${AWG_SERVER}

[Service]
Type=notify
User=veiltrium-awg
Group=veiltrium-awg
UMask=0077
RuntimeDirectory=veiltrium-awg
RuntimeDirectoryMode=0700
LoadCredential=server.json:${AWG_SERVER}
ExecStartPre=+/usr/sbin/nft list chain inet veiltrium awg_nat
ExecStartPre=+${NODE_BIN} setup ${AWG_SERVER} veiltrium-awg
ExecStart=${NODE_BIN} serve
ExecStopPost=+${NODE_BIN} teardown
Restart=on-failure
RestartSec=5s
TimeoutStartSec=25s
TimeoutStopSec=15s
LimitCORE=0
NoNewPrivileges=yes
CapabilityBoundingSet=
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
}

awg_status_json() {
    local ready=false
    if (( AWG_ACTIVE == 0 )); then printf 'null\n'; return 0; fi
    if awg_healthy; then ready=true; fi
    jq -nc --arg version "${AWG_VERSION}" --argjson port "${AWG_LISTEN}" --argjson mtu "${AWG_LINK_MTU}" \
        --arg ipv6 "${AWG_DEV6}" --argjson active "${AWG_PEERS}" --argjson ready "${ready}" \
        '{version:$version, port:$port, mtu:$mtu, ipv6:($ipv6!=""), active_peers:$active, ready:$ready}'
}
