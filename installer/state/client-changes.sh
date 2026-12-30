# ---- Adding and removing clients ---------------------------------------------
# What runs on an installed node (maintenance modes). Sets HOST, HY2_SNI, HY2_MASQ_URL,
# CERT_SHA, PK_SHA, H_NOT_AFTER, HAVE_REALITY, HAVE_TT.
node_context() {
    HOST="${PUBLIC_IP}"
    HY2_SNI="${H_SNI}"
    if [[ "${H_MASQ}" == "auto" ]]; then HY2_MASQ_URL="https://${H_SNI}"; else HY2_MASQ_URL="${H_MASQ}"; fi
    CERT_SHA=""; PK_SHA=""; H_NOT_AFTER=""
    if [[ -s "${HY2_CERT}" ]]; then
        CERT_SHA="$(cert_sha256 "${HY2_CERT}")"; PK_SHA="$(cert_pubkey_sha256 "${HY2_CERT}")"; H_NOT_AFTER="$(cert_not_after "${HY2_CERT}")"
    fi
    HAVE_REALITY=0; HAVE_TT=0
    if [[ -n "${R_SITE}" && -s "${XRAY_DIR}/config.json" ]] && systemctl is-enabled --quiet xray.service 2>/dev/null; then
        HAVE_REALITY=1
    fi
    if [[ -n "${T_USER}" && -s "${TT_DIR}/credentials.toml" ]] && systemctl is-enabled --quiet trusttunnel.service 2>/dev/null; then
        HAVE_TT=1
    fi
    return 0
}

# One indented line under a client in --list-clients: its state and limits (nothing for a plain client).
client_limits_line() {   # $1 = index
    local i="$1" txt=""
    if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then txt="DISABLED (${CL_REASON[i]:-manual}); "; fi
    if [[ -n "${CL_LIMIT[i]:-}" ]]; then txt+="limit $(size_dec "${CL_LIMIT[i]}"); "; fi
    if [[ -n "${CL_EXPIRES[i]:-}" ]]; then txt+="expires ${CL_EXPIRES[i]}; "; fi
    if [[ "${CL_RESET[i]:-none}" != "none" ]]; then txt+="resets ${CL_RESET[i]}; "; fi
    if [[ -n "${txt}" ]]; then printf '    %s\n' "${txt%; }"; fi
    return 0
}

clients_list() {
    local i
    printf '\nClients of %s (%s):\n' "${LABEL}" "${PUBLIC_IP}"
    printf '  %-24s %-18s %s\n' main "first client" "${CLIENT_FILE}"
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        printf '  %-24s %-18s %s\n' "${CL_NAMES[i]}" "added ${CL_CREATED[i]}" "${CLIENT_FILES_DIR}/${CL_NAMES[i]}.txt"
        client_limits_line "${i}"
    done
    if [[ "${H_AUTH}" == "userpass" ]]; then
        info "Hysteria: a password per client (user:password)."
    else
        info "Hysteria: one shared password; the first --add-client changes the main Hysteria link (user:password)."
    fi
    return 0
}

# Adds (credentials in ${TMPD}/client.env), removes or resets client $2 ($1 = add|remove|reset;
# a reset replaces the credentials with the ones in ${TMPD}/client.env). All protocol configs
# change as one: the services restart (connected clients reconnect within seconds), real
# clients check the result, and on any failure the previous files come back.
clients_change() {
    local mode="$1" name="$2" reg="${CLIENTS_DIR}/$2.env" old_auth="${H_AUTH}" i j k f a u ok=1
    local -a new_auths=() new_uuids=() gone_auths=() gone_uuids=() regs=("${reg}") staged=() old_st=()
    if [[ "${mode}" == "remove" || "${mode}" == "reset" ]]; then
        i="$(client_index "${name}")"
        [[ -n "${i}" ]] || die "no client ${name}."
        gone_auths+=("${name}:${CL_HPASS[i]}"); gone_uuids+=("${CL_UUID[i]}")
    fi
    if [[ "${mode}" == "apply" ]]; then
        # ${TMPD}/apply/NAME.env: the new files of the clients whose state changes (see clients_apply_plan)
        regs=()
        for f in "${TMPD}/apply"/*.env; do
            [[ -f "${f}" ]] || continue
            staged+=("${f##*/}"); regs+=("${CLIENTS_DIR}/${f##*/}")
            a="${f##*/}"; j="$(client_index "${a%.env}")"
            [[ -n "${j}" ]] || die "no client ${a%.env}."
            old_st+=("${CL_STATE[j]}")
        done
        (( ${#staged[@]} )) || die "nothing to apply."
    fi
    install -d -m 700 "${CLIENTS_DIR}"
    traffic_collect   # the services restart below and lose their counters
    local svcs=hysteria-server.service reset=""
    local -a files=("${HY2_CONFIG}" "${HY2_STATE}" "${regs[@]}")
    if (( HAVE_REALITY )); then svcs+=$'\n'xray.service; files+=("${XRAY_DIR}/config.json"); fi
    if (( HAVE_TT )); then svcs+=$'\n'trusttunnel.service; files+=("${TT_DIR}/credentials.toml"); fi
    if [[ -s "${AWG_STATE}" ]]; then
        files+=("${AWG_STATE}" "${AWG_SERVER}")
        if (( AWG_ACTIVE )); then svcs+=$'\n'veiltrium-awg.service; fi
    fi
    # A reset, deletion or deactivation must never grant the next owner
    # access by way of an old link. Restore both files on a failed change.
    local -a revoke=()
    if [[ -d "$SUB_GRANTS" ]]; then
        for f in "${regs[@]}"; do
            k="${f##*/}"; k="${k%.env}"
            if [[ "$mode" == apply ]] && ! grep -qx 'C_STATE=disabled' "$TMPD/apply/$k.env"; then continue; fi
            if feed_load "$k"; then
                files+=("$SUB_GRANTS/$k" "$FEED_FILE")
                revoke+=("$k")
            fi
        done
    fi
    txn_begin clients "${svcs}" "${files[@]}"
    for k in "${revoke[@]}"; do feed_drop "$k"; done
    case "${mode}" in
        add|reset) mv -f "${TMPD}/client.env" "${reg}" ;;
        apply) for f in "${staged[@]}"; do mv -f "${TMPD}/apply/${f}" "${CLIENTS_DIR}/${f}"; done ;;
        *) rm -f "${reg}" ;;
    esac
    load_clients
    if [[ -s "${AWG_STATE}" ]]; then
        if [[ "${mode}" == reset ]]; then reset="${name}"; fi
        awg_plan --enabled="${AWG_ACTIVE}" --reset "${reset}"
        awg_save
        load_awg
    fi
    H_AUTH="userpass"; set_hy2_auth_main
    if [[ "${mode}" == "add" || "${mode}" == "reset" ]]; then
        i="$(client_index "${name}")"
        [[ -n "${i}" ]] || die "the new client ${name} was not saved."
        if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then   # a reset client that is disabled stays out
            gone_auths+=("${name}:${CL_HPASS[i]}"); gone_uuids+=("${CL_UUID[i]}")
        else
            new_auths+=("${name}:${CL_HPASS[i]}"); new_uuids+=("${CL_UUID[i]}")
        fi
    fi
    if [[ "${mode}" == "apply" ]]; then
        for (( k = 0; k < ${#staged[@]}; k++ )); do
            j="$(client_index "${staged[k]%.env}")"
            [[ -n "${j}" ]] || die "the client ${staged[k]%.env} was not saved."
            if [[ "${CL_STATE[j]}" == "${old_st[k]}" ]]; then continue; fi
            if [[ "${CL_STATE[j]}" == "disabled" ]]; then
                gone_auths+=("${CL_NAMES[j]}:${CL_HPASS[j]}"); gone_uuids+=("${CL_UUID[j]}")
            else
                new_auths+=("${CL_NAMES[j]}:${CL_HPASS[j]}"); new_uuids+=("${CL_UUID[j]}")
            fi
        done
    fi
    step_mark write
    install -m 640 -o root -g hysteria /dev/null "${HY2_CONFIG}.new"
    hy2_server_yaml "${HY2_CONFIG}.new"
    mv -f "${HY2_CONFIG}.new" "${HY2_CONFIG}"
    save_hy2_state
    if (( HAVE_REALITY == 1 )); then
        reality_server_json "${XRAY_DIR}/config.new.json" "" "${REALITY_PORT}" "${R_SITE}"
        chown root:xray "${XRAY_DIR}/config.new.json"
        chmod 640 "${XRAY_DIR}/config.new.json"
        "${XRAY_BIN}" run -test -c "${XRAY_DIR}/config.new.json" >"${TMPD}/xray-test.log" 2>&1 \
            || { tail -5 "${TMPD}/xray-test.log"; die "Xray rejected its own config."; }
        mv -f "${XRAY_DIR}/config.new.json" "${XRAY_DIR}/config.json"
    fi
    if (( HAVE_TT == 1 )); then
        install -m 640 -o root -g trusttunnel /dev/null "${TT_DIR}/credentials.toml.new"
        tt_credentials_toml "${TT_DIR}/credentials.toml.new"
        mv -f "${TT_DIR}/credentials.toml.new" "${TT_DIR}/credentials.toml"
    fi
    step_mark restart
    info "Restarting the services: connected clients reconnect within a few seconds."
    systemctl restart hysteria-server.service || true
    if (( HAVE_REALITY == 1 )); then systemctl restart xray.service || true; fi
    if (( HAVE_TT == 1 )); then systemctl restart trusttunnel.service || true; fi

    if (( AWG_ACTIVE )); then systemctl restart veiltrium-awg.service || ok=0; fi

    # Real clients: the main client still works, every client that should work does, every
    # client that should not (removed, disabled, the previous credentials of a reset one) does not.
    step_mark check-hysteria
    if ! wait_listening -Hulpn "${HY2_PORT}" hysteria; then ok=0; warn "Hysteria did not start"; fi
    if (( ok == 1 )); then
        hy2_client_test "${HY2_SNI}" "${CERT_SHA}"
        if (( HY2_E2E != 0 )); then ok=0; warn "Hysteria: the main client does not work"; fi
    fi
    for a in "${new_auths[@]+"${new_auths[@]}"}"; do
        (( ok == 1 )) || break
        hy2_client_test "${HY2_SNI}" "${CERT_SHA}" "${a}"
        if (( HY2_E2E != 0 )); then ok=0; warn "Hysteria: the client ${a%%:*} does not work"; fi
    done
    for a in "${gone_auths[@]+"${gone_auths[@]}"}"; do
        (( ok == 1 )) || break
        hy2_client_test "${HY2_SNI}" "${CERT_SHA}" "${a}"
        if (( HY2_E2E == 0 )); then ok=0; warn "Hysteria: the client ${a%%:*} (removed or disabled) still connects"; fi
    done
    if (( ok == 1 && HAVE_REALITY == 1 )); then
        step_mark check-reality
        reality_verify_production "${R_SITE}"
        if [[ "${RP_STATUS}" != "ok" ]]; then ok=0; warn "VLESS Reality: the main client does not work"; fi
        for u in "${new_uuids[@]+"${new_uuids[@]}"}"; do
            (( ok == 1 )) || break
            RC_UUID="${u}" reality_verify_production "${R_SITE}"
            if [[ "${RP_STATUS}" != "ok" ]]; then ok=0; warn "VLESS Reality: a client that should work does not"; fi
        done
        for u in "${gone_uuids[@]+"${gone_uuids[@]}"}"; do
            (( ok == 1 )) || break
            RC_UUID="${u}" RP_TRIES=1 reality_verify_production "${R_SITE}"
            if [[ "${RP_STATUS}" == "ok" ]]; then ok=0; warn "VLESS Reality: a removed or disabled client still connects"; fi
        done
    fi
    if (( ok == 1 && HAVE_TT == 1 )); then
        step_mark check-trusttunnel
        if wait_listening -Htlpn "${TT_PORT}" trusttunnel_end && wait_listening -Hulpn "${TT_PORT}" trusttunnel_end; then
            tt_checks
            if [[ "${TT_VPS_H2}" != "ok" ]]; then ok=0; warn "TrustTunnel: no answer with its certificate"; fi
        else
            ok=0; warn "TrustTunnel did not start"
        fi
    fi
    if (( AWG_ACTIVE )); then
        step_mark check-amneziawg
        if ! awg_healthy; then ok=0; warn "AmneziaWG did not load the expected peer list"; fi
    fi
    if (( ok == 0 )); then
        txn_restore clients
        alert_notify rollback "a client change did not pass the checks; the previous clients and settings were restored."
        AUDIT_ROLLBACK=1
        die "the change did not pass the checks; the previous clients and settings were restored."
    fi
    step_mark commit
    CLIENT_FILES_STALE=1
    txn_commit clients
    if [[ "${mode}" == "remove" ]]; then traffic_forget "${name}"; fi

    TT_URL=""
    if (( HAVE_TT == 1 )); then
        TT_URL="$(tt_export_link "${T_USER}")"
        # the endpoint's certificate and hostname did not change: the existing link stays valid
        if [[ -z "${TT_URL}" ]]; then TT_URL="$(grep -m1 '^tt://' "${CLIENT_FILE}" 2>/dev/null || true)"; fi
    fi
    local -a changed=()
    if [[ "${old_auth}" != "${H_AUTH}" ]]; then changed+=(main); fi
    for f in "${regs[@]}"; do
        f="${f##*/}"
        changed+=("${f%.env}")
    done
    write_client_files "${changed[@]}"
    if [[ "$old_auth" != "$H_AUTH" ]]; then feed_refresh main; fi
    write_probe_profile
    CLIENT_FILES_STALE=0
    # the report keeps its checks; only the client numbers change
    if [[ -s "${REPORT_FILE}" ]] && command -v jq >/dev/null 2>&1; then
        jq --argjson n "${#CL_NAMES[@]}" --arg a "${H_AUTH}" '.clients = {added: $n, hysteria_auth: $a}' \
            "${REPORT_FILE}" > "${TMPD}/report.json" && install -m 600 "${TMPD}/report.json" "${REPORT_FILE}" || true
    fi
    if [[ "${mode}" == "add" ]]; then
        local checked="Hysteria"
        if (( HAVE_REALITY == 1 )); then checked+=", VLESS Reality"; fi
        if (( HAVE_TT == 1 )); then checked+=", TrustTunnel (certificate)"; fi
        ok "Client ${name} added; checked with real clients: ${checked}."
    elif [[ "${mode}" == "reset" ]]; then
        local checked="Hysteria"
        if (( HAVE_REALITY == 1 )); then checked+=", VLESS Reality"; fi
        ok "Client ${name} reset: new credentials work, the previous ones no longer do (checked with real clients: ${checked}; TrustTunnel: its password list was rewritten and the service answers)."
        info "Send ${name} the new details: ${CLIENT_FILES_DIR}/${name}.txt  (bash $0 --show-client ${name})"
    elif [[ "${mode}" == "apply" ]]; then
        local checked="Hysteria"
        if (( HAVE_REALITY == 1 )); then checked+=", VLESS Reality"; fi
        ok "Client changes applied: ${#new_auths[@]} now accepted, ${#gone_auths[@]} now refused (checked with real clients: ${checked}; TrustTunnel: its password list was rewritten and the service answers)."
    else
        ok "Client ${name} removed: its credentials no longer work."
    fi
    if [[ "${old_auth}" != "userpass" ]]; then
        warn "Hysteria now has a password per client. The MAIN client's Hysteria link and JSON changed"
        warn "(password -> main:<password>): update them on its devices (on the router: section 6 of"
        warn "${CLIENT_FILE}; a copy of ${PROBE_PROFILE} on the router too). VLESS Reality and TrustTunnel"
        warn "links of the main client stay the same."
    fi
    return 0
}
