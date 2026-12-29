# Writes the production config for site $1, restarts Xray and checks it with a
# real client. SWITCH_OK=1: works, state saved; 0: did not work, previous state
# restored. Called as a plain command (not in an "if"), so that any failure inside
# still stops the run and the EXIT trap restores the previous files.
reality_switch() {
    local site="$1"
    txn_begin reality xray.service "${XRAY_DIR}/config.json" "${XRAY_STATE}"
    reality_server_json "${XRAY_DIR}/config.new.json" "" "${REALITY_PORT}" "${site}"
    chown root:xray "${XRAY_DIR}/config.new.json"
    chmod 640 "${XRAY_DIR}/config.new.json"
    "${XRAY_BIN}" run -test -c "${XRAY_DIR}/config.new.json" >"${TMPD}/xray-test.log" 2>&1 \
        || { tail -5 "${TMPD}/xray-test.log"; die "Xray rejected its own config."; }
    mv -f "${XRAY_DIR}/config.new.json" "${XRAY_DIR}/config.json"
    systemctl enable xray.service >/dev/null 2>&1
    traffic_collect   # the restart resets Xray's counters
    systemctl restart xray.service || true
    reality_verify_production "${site}"
    SWITCH_OK=0
    if [[ "${RP_STATUS}" == "ok" && "${RP_FALLBACK}" == "ok" ]]; then
        R_SITE="${site}"
        save_reality_state
        firewall_checkpoint
        txn_commit reality
        SWITCH_OK=1
        return 0
    fi
    txn_restore reality
    firewall_restore_reality
    return 0
}

# Keeps the working site $1. The config text is the same as before, so Xray restarts
# only when its binary or unit changed or it is not running. Sets REALITY_OK.
reality_keep() {
    local site="$1"
    reality_server_json "${XRAY_DIR}/config.new.json" "" "${REALITY_PORT}" "${site}"
    chown root:xray "${XRAY_DIR}/config.new.json"
    chmod 640 "${XRAY_DIR}/config.new.json"
    if cmp -s "${XRAY_DIR}/config.new.json" "${XRAY_DIR}/config.json" 2>/dev/null; then
        rm -f "${XRAY_DIR}/config.new.json"
        if (( ${RESTART_XRAY:-0} == 1 )) || ! systemctl is-active --quiet xray.service; then
            systemctl restart xray.service || true
        fi
        reality_verify_production "${site}"
        R_SITE="${site}"
        if [[ "${RP_STATUS}" == "ok" ]]; then
            REALITY_OK=1
            save_reality_state
            firewall_checkpoint
        else
            firewall_restore_reality
        fi
    else
        rm -f "${XRAY_DIR}/config.new.json"
        reality_switch "${site}"
        if (( SWITCH_OK == 1 )); then
            REALITY_OK=1
        else
            R_SITE="${site}"
            ROLLBACKS+=("reality: the rewritten config for ${site} failed its check; previous config restored")
        fi
    fi
    return 0
}

save_reality_state() {
    install -m 600 /dev/null "${XRAY_STATE}.new"
    printf 'R_UUID=%q\nR_PRIV=%q\nR_PUB=%q\nR_SID=%q\nR_SITE=%q\n' \
        "${R_UUID}" "${R_PRIV}" "${R_PUB}" "${R_SID}" "${R_SITE}" > "${XRAY_STATE}.new"
    if [[ -n "${R_STATS_PORT}" ]]; then printf 'R_STATS_PORT=%q\n' "${R_STATS_PORT}" >> "${XRAY_STATE}.new"; fi
    if [[ -n "${R_ADMIN_UUID}" ]]; then printf 'R_ADMIN_UUID=%q\n' "${R_ADMIN_UUID}" >> "${XRAY_STATE}.new"; fi
    mv -f "${XRAY_STATE}.new" "${XRAY_STATE}"
}
