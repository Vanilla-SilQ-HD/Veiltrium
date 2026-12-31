# =============================================================================
# Maintenance modes: no install log, no package changes.
# =============================================================================
if [[ "${MODE}" != "install" ]]; then
    LIGHT=1
    if [[ "${JSON_OUT}" == "-" ]]; then exec 8>&1 1>&2; fi
    if [[ "${MODE}" == "audit" ]]; then
        AUDIT_N=$((10#${AUDIT_N}))
        if (( AUDIT_N < 1 )); then AUDIT_N=1; fi
        if [[ -n "${JSON_OUT}" ]]; then command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."; fi
        audit_show "${AUDIT_N}"
        exit 0
    fi
    if old_layout_present; then
        die "this node was installed by hy2-secure-install.sh: run the installer once (bash veiltrium.sh) to move it to the Veiltrium names first."
    fi
    if [[ "${MODE}" == "uninstall" ]]; then
        banner
        uninstall_main
        exit 0
    fi
    TMPD="$(mktemp -d /root/.veiltrium.XXXXXX)"
    chmod 700 "${TMPD}"
    # An interrupted change first: its half-written files must not be read as "damaged".
    if txn_pending; then
        if [[ "${MODE}" == "watch" || -n "${VEILTRIUM_TIMER:-}" ]]; then exit 0; fi
        if [[ "${MODE}" == "diagnose" || "${MODE}" == "dry-run" || "${MODE}" == "status" ]]; then
            die "an interrupted change is pending; it is restored automatically within a minute (or by the next install run). Try again then."
        fi
        recover_interrupted
    fi
    detect_ssh_ports
    load_candidates
    load_reality_state
    load_hy2_state
    load_tt_state
    load_probe_env
    load_ports
    case "${MODE}" in subscribe|subscription|unsubscribe|refresh-feeds|status|standby-status|standby-receipt|verify-standby|list-clients|show-client|qr|add-client|remove-client|reset-client|set-client|disable-client|enable-client|enforce|trial) load_clients ;; esac
    load_node_name
    SUB_DOMAIN=""; SUB_PORT=""; SUB_CERT=""; SUB_KEY=""
    feed_config
    load_awg
    load_ru_routes
    set_hy2_auth_main
    PUBLIC_IP="${PUBLIC_IP:-${PROBE_SERVER}}"
    if [[ -n "${H_PORT}" ]]; then HY2_PORT="${H_PORT}"; fi
    case "${MODE}" in
        subscribe|subscription|unsubscribe|refresh-feeds)
            [[ -n "$H_PASSWORD" && -n "$PUBLIC_IP" ]] || die "No installed node."
            node_context
            if (( ! HAVE_REALITY )); then R_SITE=""; fi
            if [[ "$MODE" == refresh-feeds ]]; then
                (( SUB_ACTIVE )) || exit 0
                feed_activate
                (( SUB_READY )) || die "Subscription HTTPS is not ready. Check the errors above."
                if [[ "$RU_BYPASS" == 1 ]]; then
                    NODE_TOOL="$NODE_BIN"
                    start_ru_routes
                    finish_ru_routes
                fi
                feed_refresh_all
                feed_bootstrap
                if (( FEED_CREATED )); then info "Personal link and QR ready. Run veiltrium subscription main."; fi
            else
                feed_command "$CLIENT_ARG" "$MODE" "$SUB_FORMAT"
            fi
            exit 0 ;;
        standby-status|standby-receipt|verify-standby)
            [[ -n "${H_PASSWORD}" && -n "${PROBE_KEY}" ]] || die "no installed node with a probe key; run the installer first."
            command -v jq >/dev/null 2>&1 || die "jq is missing."
            if [[ "${MODE}" == "verify-standby" ]]; then standby_verify "${CLIENT_ARG}"
            elif [[ "${MODE}" == "standby-receipt" ]]; then
                if [[ -n "${JSON_OUT}" ]]; then standby_status_json | json_emit; else standby_receipt; fi
            elif [[ -n "${JSON_OUT}" ]]; then standby_status_json | json_emit
            else standby_status_json | jq -r '.servers[] | "\(.server): \(.state) (snapshot \(.checked_at // "never"))"'; fi
            exit 0 ;;
        export)
            export_node "${EXPORT_FILE}"
            exit 0 ;;
        import-mts)
            mts_import "${IMPORT_FILE}" || die "no usable results for this server in ${IMPORT_FILE}."
            exit 0 ;;
        watch)
            (( A_ENABLED == 1 )) || exit 0
            command -v jq >/dev/null 2>&1 || exit 0
            WATCH_SVCS=()
            if [[ -n "${H_PASSWORD}" ]]; then WATCH_SVCS+=(hysteria-server); fi
            if [[ -n "${R_SITE}" ]]; then WATCH_SVCS+=(xray); fi
            if [[ -n "${T_USER}" ]]; then WATCH_SVCS+=(trusttunnel); fi
            if (( AWG_ACTIVE )); then WATCH_SVCS+=(veiltrium-awg); fi
            alert_watch_services "${WATCH_SVCS[@]+"${WATCH_SVCS[@]}"}"
            alert_watch_standby
            exit 0 ;;
        test-alert)
            (( A_ENABLED == 1 )) || die "no alert channel is set: give ALERT_TG_TOKEN and ALERT_TG_CHAT and/or ALERT_WEBHOOK."
            alert_save
            command -v jq >/dev/null 2>&1 || warn "jq is missing: the webhook cannot be tested (run the installer once)."
            info "Channels: $(alert_describe)"
            alert_send "${LABEL} (${PUBLIC_IP:-unknown}): test alert from veiltrium --test-alert. Alerts work." test
            TA_FAIL=0
            for TA_CH in "Telegram:${A_RES_TG}" "Webhook:${A_RES_HOOK}"; do
                case "${TA_CH#*:}" in
                    off) ;;
                    ok) ok "${TA_CH%%:*}: delivered" ;;
                    *) warn "${TA_CH%%:*}: ${TA_CH#*:}"; TA_FAIL=1 ;;
                esac
            done
            if (( TA_FAIL == 1 )); then DIE_CODE=1; die "a test alert was not delivered (see above)."; fi
            exit 0 ;;
        trial-stop)
            trial_stop
            exit 0 ;;
        trial)
            trial_start "${TRIAL_SITES}"
            exit 0 ;;
        panel-password)
            [[ -x "${PANEL_BIN}" ]] && id -u veiltrium-panel >/dev/null 2>&1 \
                || die "the web panel is not installed (run the installer; PANEL_ENABLE=0 turns it off)."
            panel_new_password "${PUBLIC_IP:-SERVER_IP}"
            cat "${PANEL_FILE}"
            exit 0 ;;
        check-russia)
            command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
            [[ -n "${H_PASSWORD}" && -n "${PUBLIC_IP}" ]] || die "this server has no installed node yet: run the installer once (bash $0) first."
            russia_check force
            if [[ -n "${JSON_OUT}" ]]; then
                if [[ -s "${TMPD}/russia.json" ]]; then json_emit < "${TMPD}/russia.json"; else echo '{"verdict":"unchecked"}' | json_emit; fi
            fi
            exit 0 ;;
        traffic|traffic-reset)
            command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
            [[ -n "${H_PASSWORD}" ]] || die "this server has no installed node yet: run the installer once (bash $0) first."
            if [[ "${MODE}" == "traffic" ]]; then
                traffic_show
            else
                traffic_reset
                ok "All traffic counters are zero now."
            fi
            exit 0 ;;
        status)
            command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
            [[ -n "${H_PASSWORD}" ]] || die "this server has no installed node yet: run the installer once (bash $0) first."
            if [[ -n "${JSON_OUT}" ]]; then
                status_json | json_emit
            else
                status_json | jq -r '"\(.node_name) \(.server), \(.os); Veiltrium \(.script_version)",
                    (.services | to_entries[] | "  \(.key): \(.value)"),
                    (if .amneziawg then "  AmneziaWG \(.amneziawg.version): UDP \(.amneziawg.port), MTU \(.amneziawg.mtu), active peers \(.amneziawg.active_peers), ready \(.amneziawg.ready)" else empty end),
                    (if .routing.ru_direct then "  direct RU profiles: RIPEstat \(.routing.date)"
                     elif .routing.requested then "  full tunnel: no current RU list" else "  full tunnel" end),
                    "  clients: main + \(.clients.added) added; reboot required: \(.reboot_required)",
                    "  load \(.resources.load.m1) \(.resources.load.m5) \(.resources.load.m15) (\(.resources.cpus) CPU); memory \(.resources.memory_mb.used)/\(.resources.memory_mb.total) MiB; disk / \(.resources.disk_mb.used)/\(.resources.disk_mb.total) MiB; up \((.uptime_seconds / 86400) | floor) d \(((.uptime_seconds % 86400) / 3600) | floor) h",
                    (if (.standby | length) > 0 then "  standby servers: \(.standby | join(", "))" else empty end),
                    (if ((.russia.bad_streak // 0) >= 2) then
                        "  WARNING: not reachable from Russia in \(.russia.bad_streak) checks in a row: \(.russia.verdict) (\((.russia.networks // []) | join(", "))); consider moving to a new server or switching clients to a standby address"
                     else empty end)'
            fi
            exit 0 ;;
        list-clients|show-client|qr|add-client|remove-client|reset-client|set-client|disable-client|enable-client|enforce)
            [[ -n "${H_PASSWORD}" && -n "${PUBLIC_IP}" && -s "${CLIENT_FILE}" ]] \
                || die "this server has no installed node yet: run the installer once (bash $0) first."
            node_context
            if (( ! HAVE_REALITY )); then R_SITE=""; fi
            case "${MODE}" in
                list-clients)
                    if [[ -n "${JSON_OUT}" ]]; then clients_json | json_emit; else clients_list; fi ;;
                show-client|qr)
                    if [[ "${CLIENT_ARG}" == "main" ]]; then CLIENT_TXT="${CLIENT_FILE}"
                    elif [[ "${CLIENT_ARG}" =~ ${CLIENT_RE} && -n "$(client_index "${CLIENT_ARG}")" && \
                            -s "${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt" ]]; then
                        CLIENT_TXT="${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt"
                    else
                        die "no client ${CLIENT_ARG} (see --list-clients)."
                    fi
                    if [[ "${MODE}" == "qr" ]]; then
                        [[ -z "${JSON_OUT}" ]] || die "--qr prints to the terminal only (no --json)."
                        if client_is_disabled "${CLIENT_ARG}"; then die "Enable this client before exporting its QR code."; fi
                        qr_show "${CLIENT_TXT}"
                    elif [[ -n "${JSON_OUT}" ]]; then
                        client_json "${CLIENT_ARG}" "$(grep -m1 '^tt://' "${CLIENT_TXT}" 2>/dev/null || true)" \
                            "$(grep '^tt://' "${CLIENT_TXT}" 2>/dev/null | tail -n +2 || true)" | json_emit
                    else
                        if client_is_disabled "${CLIENT_ARG}"; then client_details "${CLIENT_ARG}" "" "${CLIENT_TXT}"
                        else cat "${CLIENT_TXT}"; fi
                    fi ;;
                add-client|remove-client|reset-client)
                    [[ "${CLIENT_ARG}" =~ ${CLIENT_RE} && "${CLIENT_ARG}" != "main" ]] \
                        || die "a client name is 1-32 characters: a-z, 0-9, _ and - (not \"main\")."
                    [[ -x "${RECOVER_BIN}" ]] || die "run the installer once (bash $0) first."
                    if trial_active; then die "a Reality trial is running; end it first: bash $0 --trial-stop"; fi
                    banner
                    if [[ "${MODE}" == "add-client" ]]; then
                        [[ -z "$(client_index "${CLIENT_ARG}")" ]] || die "client ${CLIENT_ARG} already exists."
                        [[ "${CLIENT_ARG}" != "${T_USER}" ]] || die "this name is taken by the main client; choose another."
                        (( ${#CL_NAMES[@]} < 250 )) || die "too many clients (250)."
                        write_client_env "${TMPD}/client.env" "${CLIENT_ARG}" "$(cat /proc/sys/kernel/random/uuid)" \
                            "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "$(date +%F)"
                        AUTH_BEFORE="${H_AUTH}"
                        clients_change add "${CLIENT_ARG}"
                        if [[ -z "${JSON_OUT}" ]]; then
                            printf '\n'
                            cat "${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt"
                            printf '\n(Saved in %s, root only.)\n' "${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt"
                        fi
                    else
                        [[ -n "$(client_index "${CLIENT_ARG}")" ]] || die "no client ${CLIENT_ARG} (see --list-clients)."
                        AUTH_BEFORE="${H_AUTH}"
                        if [[ "${MODE}" == "reset-client" ]]; then
                            i="$(client_index "${CLIENT_ARG}")"
                            write_client_env "${TMPD}/client.env" "${CLIENT_ARG}" "$(cat /proc/sys/kernel/random/uuid)" \
                                "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "${CL_CREATED[i]}" \
                                "${CL_LIMIT[i]}" "${CL_EXPIRES[i]}" "${CL_RESET[i]}" "${CL_STATE[i]}" "${CL_REASON[i]}"
                            clients_change reset "${CLIENT_ARG}"
                            if [[ -z "${JSON_OUT}" ]]; then
                                printf '\n'
                                cat "${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt"
                                printf '\n(Saved in %s, root only.)\n' "${CLIENT_FILES_DIR}/${CLIENT_ARG}.txt"
                            fi
                        else
                            clients_change remove "${CLIENT_ARG}"
                        fi
                    fi
                    step_mark finished
                    if [[ -n "${JSON_OUT}" ]]; then
                        jq -n --arg action "${MODE%-client}" --arg name "${CLIENT_ARG}" --arg before "${AUTH_BEFORE}" \
                            '{schema: "veiltrium-result/1", ok: true, action: $action, name: $name,
                              main_hysteria_link_changed: ($before != "userpass")}' | json_emit
                    fi ;;
                set-client|disable-client|enable-client|enforce)
                    if [[ "${MODE}" != "enforce" ]]; then
                        [[ "${CLIENT_ARG}" =~ ${CLIENT_RE} && "${CLIENT_ARG}" != "main" ]] \
                            || die "a client name is 1-32 characters: a-z, 0-9, _ and - (not \"main\")."
                    fi
                    [[ -x "${RECOVER_BIN}" ]] || die "run the installer once (bash $0) first."
                    if trial_active; then
                        if [[ -n "${VEILTRIUM_TIMER:-}" ]]; then exit 0; fi
                        die "a Reality trial is running; end it first: bash $0 --trial-stop"
                    fi
                    command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
                    if [[ -z "${VEILTRIUM_TIMER:-}" ]]; then banner; fi
                    AUTH_BEFORE="${H_AUTH}"
                    client_limits_main "${MODE}" "${CLIENT_ARG}"
                    step_mark finished
                    if [[ -n "${JSON_OUT}" ]]; then
                        jq -n --arg action "${MODE%-client}" --arg name "${CLIENT_ARG}" --argjson extra "${RESULT_EXTRA}" \
                            '{schema: "veiltrium-result/1", ok: true, action: $action, name: $name,
                              main_hysteria_link_changed: false} + $extra' | json_emit
                    fi ;;
            esac
            exit 0 ;;
    esac
    command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
    banner
    printf '\n%s: nothing on the server is changed\n' "${MODE}"
    if trial_active; then
        # shellcheck disable=SC1090
        source "${TRIAL_ENV}" 2>/dev/null || true
        warn "A Reality trial is running (${TRIAL_SITES:-?}); end: bash $0 --trial-stop"
    fi
    load_ru_blocklist
    if [[ "${MODE}" == "dry-run" ]]; then
        [[ -n "${R_PRIV}" ]] || warn "No Reality keys on this server yet: only the direct checks run."
        info "Candidates (${CAND_SOURCE}): ${CAND_LIST[*]}"
        reality_sites "${R_SITE}" "${H_SNI}" "${T_SNI}"
        reality_evaluate "${SITES[@]}"
        reality_choose "${R_SITE}"
        selection_json > "${TMPD}/selection.json"
        printf '\n'
        info "Current Reality site: ${R_SITE:-none}"
        info "--reselect-reality would: ${R_DECISION}"
        if [[ -n "${R_CHOSEN}" && "${R_CHOSEN}" != "${R_SITE}" ]]; then
            info "Clients would only change sni / server_name of the VLESS link to ${R_CHOSEN};"
            info "UUID, public key and shortId stay; Hysteria and TrustTunnel are not affected."
        fi
        if [[ -n "${JSON_OUT}" ]]; then
            build_report | json_emit
            if [[ "${JSON_OUT}" != "-" ]]; then ok "JSON report: ${JSON_OUT}"; fi
        fi
        exit 0
    fi
    # --diagnose
    DIAG_FAIL=0
    for svc in hysteria-server xray trusttunnel; do
        state="$(systemctl is-active "${svc}" 2>/dev/null || true)"
        if [[ "${state}" == "active" ]]; then ok "${svc}: active"; else warn "${svc}: ${state:-unknown}"; fi
    done
    info "Hysteria $("${HY2_BIN}" version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || echo '?'), Xray $("${XRAY_BIN}" version 2>/dev/null | awk 'NR==1{print "v"$2}' || echo '?'), TrustTunnel v$("${TT_BIN}" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || echo '?')"
    if (( AWG_ACTIVE )); then
        if awg_healthy; then ok "AmneziaWG ${AWG_VERSION} ready on ${AWG_LISTEN}/UDP, MTU ${AWG_LINK_MTU}, ${AWG_PEERS} active peer(s)"
        else warn "AmneziaWG health check failed"; DIAG_FAIL=1; fi
    fi
    info "Node ${LABEL}: clients main + $(count_clients) added (see --list-clients); the checks below use the main client"
    if [[ -n "${R_SITE}" ]]; then
        printf '\n'; info "VLESS Reality: SNI ${R_SITE}, port ${REALITY_PORT}/TCP; candidates (${CAND_SOURCE}): ${CAND_LIST[*]}"
        prescreen_site "${R_SITE}"
        if [[ "${PS_GATE}" == "pass" ]]; then ok "${R_SITE} from this server: TLS 1.3 + h2 + valid certificate, ${PS_TLS_MED} ms (HTTP ${PS_HTTP})"
        else warn "${R_SITE} from this server: ${PS_REASON}"; DIAG_FAIL=1; fi
        reality_verify_production "${R_SITE}"
        REALITY_VPS="failed"
        if [[ "${RP_STATUS}" == "ok" ]]; then REALITY_VPS="verified"; ok "A real Reality client works on port ${REALITY_PORT} (${RP_MED} ms)"
        else warn "The Reality client does not work on port ${REALITY_PORT}"; DIAG_FAIL=1; fi
        if [[ "${RP_FALLBACK}" == "ok" ]]; then ok "A prober without the key sees the real certificate of ${R_SITE}"
        else warn "A prober without the key does not get the certificate of ${R_SITE}"; DIAG_FAIL=1; fi
        info "Home network (MTS) for this SNI: $(mts_status reality "${R_SITE}")"
    else
        REALITY_VPS="off"; info "VLESS Reality: not configured"
    fi
    if [[ -n "${H_PASSWORD}" ]]; then
        HY2_SNI="${H_SNI}"
        CERT_SHA="$(cert_sha256 "${HY2_CERT}")"; PK_SHA="$(cert_pubkey_sha256 "${HY2_CERT}")"; H_NOT_AFTER="$(cert_not_after "${HY2_CERT}")"
        if [[ "${H_MASQ}" == "auto" ]]; then HY2_MASQ_URL="https://${H_SNI}"; else HY2_MASQ_URL="${H_MASQ}"; fi
        printf '\n'; info "Hysteria 2: SNI ${H_SNI}, port ${HY2_PORT}/UDP, self-signed certificate (pinned), valid until ${H_NOT_AFTER}"
        info "  pinSHA256 ${CERT_SHA}; sing-box key pin ${PK_SHA}; masquerade ${HY2_MASQ_URL}"
        hy2_client_test "${H_SNI}" "${CERT_SHA}"
        HY2_VPS="failed"
        if (( HY2_E2E == 0 )); then HY2_VPS="verified"; ok "A real Hysteria client with certificate pinning works"
        else warn "The Hysteria client does not work"; DIAG_FAIL=1; fi
        info "Home network (MTS) for this SNI: $(mts_status hysteria2 "${H_SNI}")"
    fi
    if [[ -n "${T_USER}" ]]; then
        TT_CERT_SHA="$(cert_sha256 "${TT_DIR}/cert.pem")"
        printf '\n'; info "TrustTunnel: hostname ${T_SNI}, port ${TT_PORT}/TCP+UDP, self-signed certificate embedded in the link"
        tt_checks
        if [[ "${TT_VPS_H2}" == "ok" ]]; then ok "HTTP/2 (TCP): the pinned certificate is presented"; else warn "HTTP/2 (TCP): unexpected certificate or no answer"; DIAG_FAIL=1; fi
        case "${TT_VPS_H3}" in
            ok) ok "HTTP/3 (QUIC): the pinned certificate is presented" ;;
            fail) warn "HTTP/3 (QUIC): no answer or unexpected certificate"; DIAG_FAIL=1 ;;
            *) info "HTTP/3 (QUIC): not checked (this OpenSSL has no QUIC client)" ;;
        esac
        info "Home network (MTS): HTTP/2 $(mts_status tt_h2 "${T_SNI}"), HTTP/3 $(mts_status tt_h3 "${T_SNI}")"
    fi
    printf '\n'
    for s in "${R_SITE}" "${H_SNI}" "${T_SNI}"; do
        if [[ -n "${s}" ]] && ru_blocked "${s}"; then
            warn "${s} is on the RKN block list: choose another name (--reselect-reality, HY2_SNI=auto, TT_SNI=auto)"; DIAG_FAIL=1
        fi
    done
    if [[ "${RU_BL_STATE}" == "ok" ]]; then ok "No server name of this node is on the RKN block list"; fi
    russia_check
    if [[ "${RU_VERDICT}" == "blocked" ]]; then DIAG_FAIL=1; fi
    if [[ -n "${JSON_OUT}" ]]; then
        build_report | json_emit
        if [[ "${JSON_OUT}" != "-" ]]; then printf '\n'; ok "JSON report: ${JSON_OUT}"; fi
    fi
    exit $(( DIAG_FAIL == 0 ? 0 : 2 ))
fi
