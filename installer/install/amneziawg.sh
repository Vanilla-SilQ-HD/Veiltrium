# ---- Activate the prepared node helper and protocol after the proxy checks ----
# Change the firewall, service, server credential and client keys as one unit.
install_awg() {
    local src="${TMPD}/awg" restart=0 enabled=0
    [[ -n "${NODE_TOOL}" ]] || return 0
    if [[ -s "${src}/amneziawg.json" ]]; then
        if [[ -s "${src}/server.json" ]]; then
            enabled=1
            if ! id -u veiltrium-awg >/dev/null 2>&1; then
                useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin veiltrium-awg
            fi
            uninstall_user_ours veiltrium-awg || die "Unexpected account for veiltrium-awg; cannot safely assign the tunnel."
            awg_service_text > "${src}/service"
            if ! cmp -s "${src}/service" "${AWG_UNIT}" || ! cmp -s "${src}/server.json" "${AWG_SERVER}" || \
                ! cmp -s "${NODE_TOOL}" "${NODE_BIN}" || ! awg_healthy; then restart=1; fi
        fi
        txn_begin amneziawg veiltrium-awg.service "${AWG_STATE}" "${AWG_SERVER}" "${AWG_UNIT}" "${NODE_BIN}" /etc/nftables.conf
        if (( enabled == 0 || restart )); then
            if systemctl is-active --quiet veiltrium-awg.service; then
                traffic_collect
                systemctl stop veiltrium-awg.service
            fi
        fi
    fi
    if ! cmp -s "${NODE_TOOL}" "${NODE_BIN}"; then
        install -m 755 "${NODE_TOOL}" "${NODE_BIN}.new"
        mv -f "${NODE_BIN}.new" "${NODE_BIN}"
    fi
    NODE_TOOL="${NODE_BIN}"
    [[ -s "${src}/amneziawg.json" ]] || return 0
    awg_save
    load_awg
    if (( enabled )); then
        install -m 644 "${src}/service" "${AWG_UNIT}.new"
        mv -f "${AWG_UNIT}.new" "${AWG_UNIT}"
        systemctl daemon-reload
        apply_firewall "${REALITY_ENABLE}"
        systemctl enable veiltrium-awg.service >/dev/null 2>&1
        if ! systemctl start veiltrium-awg.service || ! awg_healthy; then
            systemctl stop veiltrium-awg.service || true
            txn_restore amneziawg
            AUDIT_ROLLBACK=1
            die "AmneziaWG did not pass its startup checks. Restored previous settings and firewall."
        fi
        ok "AmneziaWG ${AWG_VERSION}: UDP ${AWG_LISTEN}, MTU ${AWG_LINK_MTU}, ${AWG_PEERS} active peer(s)"
        if [[ -z "${AWG_DEV6}" ]]; then info "No suitable IPv6 uplink. IPv6 in the AmneziaWG tunnel is blocked."; fi
        if (( restart )); then CHANGES+=("AmneziaWG"); fi
    else
        systemctl disable --now veiltrium-awg.service >/dev/null 2>&1 || true
        apply_firewall "${REALITY_ENABLE}"
        info "AmneziaWG off. Keys kept for a future AWG_ENABLE=1 install."
    fi
    txn_commit amneziawg
}
install_awg
refresh_ru_routes
