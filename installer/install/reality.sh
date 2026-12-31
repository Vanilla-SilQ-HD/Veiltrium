# =============================================================================
step 9 "VLESS Reality mask site"
# Normal runs keep the working site (links do not change). The site is chosen by
# measurements only on a fresh node, with --reselect-reality, or with REALITY_SNI.
REALITY_OK=0
REALITY_VPS="off"
R_SITE=""; R_UUID=""; R_PUB=""; R_SID=""
R_DECISION=""
R_TOP3=""
REALITY_SSH_BANNER=""
RP_FALLBACK="untested"
install -d -m 700 "${STATE_DIR}"
save_candidates
load_ru_blocklist
if [[ "${RU_BL_STATE}" == "ok" ]]; then
    info "RKN block list: $(wc -l < "${TMPD}/ru-blocked") domains; a site on it is never chosen"
else
    warn "The RKN block list could not be downloaded; the site choice runs without it."
fi
if [[ "${REALITY_ENABLE}" == "1" ]]; then
    load_reality_state
    PREV_SITE="${R_SITE}"
    if [[ -n "${R_UUID}" ]]; then
        ok "Reality keys kept from the previous run (new ones: VT_RECONFIGURE=1)"
    else
        PREV_SITE=""
        R_UUID="$("${XRAY_BIN}" uuid)"
        KEYS="$("${XRAY_BIN}" x25519)"
        R_PRIV="$(awk -F': ' 'NR==1{print $2}' <<<"${KEYS}")"
        R_PUB="$(awk -F': ' 'NR==2{print $2}' <<<"${KEYS}")"
        unset KEYS
        R_SID="$(openssl rand -hex 8)"
        R_SITE=""
    fi
    [[ "${R_UUID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ && \
       "${R_PRIV}" =~ ^[A-Za-z0-9_-]{43}$ && "${R_PUB}" =~ ^[A-Za-z0-9_-]{43}$ && \
       "${R_SID}" =~ ^[0-9a-f]{16}$ ]] || die "Xray produced keys in an unexpected format."
    # The panel's own VLESS profile (PANEL_VPN=1): kept between runs; turning it off removes it, and
    # turning it on again gives a new one.
    PREV_ADMIN="${R_ADMIN_UUID}"
    if [[ "${PANEL_ENABLE}" == "1" && "${PANEL_VPN}" == "1" ]]; then
        if [[ -z "${R_ADMIN_UUID}" ]]; then R_ADMIN_UUID="$("${XRAY_BIN}" uuid)"; fi
        [[ "${R_ADMIN_UUID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
            || die "Xray produced a UUID in an unexpected format."
    else
        R_ADMIN_UUID=""
    fi
    if [[ -n "${PREV_SITE}" && "${PREV_ADMIN}" != "${R_ADMIN_UUID}" ]]; then
        if [[ -n "${R_ADMIN_UUID}" && -n "${PREV_ADMIN}" ]]; then
            CHANGES+=("panel: a new VLESS profile for the panel (see ${PANEL_FILE}); the old one no longer works")
        elif [[ -n "${R_ADMIN_UUID}" ]]; then
            CHANGES+=("panel: also reachable through VLESS Reality with its own profile (see ${PANEL_FILE}; off: PANEL_VPN=0)")
        else
            CHANGES+=("panel: no longer reachable through VLESS Reality (its profile was removed)")
        fi
    fi
    # Traffic counters: the statistics API listens on a loopback port of its own (kept between runs).
    R_STATS_PORT="$(stats_port_pick "${R_STATS_PORT}" xray "${REALITY_PORT}" "${HY2_PORT}" "${TT_PORT}" "${PANEL_PORT}" "${H_STATS_PORT}")"
    systemctl enable xray.service >/dev/null 2>&1

    if [[ -n "${PREV_SITE}" && "${REALITY_RESELECT}" != "1" && ( -z "${REALITY_SNI}" || "${REALITY_SNI}" == "${PREV_SITE}" ) ]]; then
        info "Site ${PREV_SITE} kept (re-evaluate: --reselect-reality)"
        reality_keep "${PREV_SITE}"
        R_DECISION="kept ${PREV_SITE} (normal run: no re-selection)"
        if (( REALITY_OK == 1 )); then
            REALITY_VPS="verified"
            ok "VLESS Reality works on ${REALITY_PORT}/TCP, masked as ${R_SITE}"
        else
            REALITY_VPS="failed"
            warn "The VLESS Reality check failed; kept the previous settings (${R_SITE}). Run the script again later,"
            warn "or let it pick another site: bash $0 --reselect-reality"
        fi
    else
        if [[ -n "${REALITY_SNI}" ]]; then
            SITES=("${REALITY_SNI}")
            info "Checking the requested site ${REALITY_SNI}:"
        else
            # the current site competes too, even if it is no longer in the list;
            # the names of Hysteria and TrustTunnel are left out (separate identities)
            load_tt_state
            reality_sites "${PREV_SITE}" "${H_SNI}" "${T_SNI}"
            info "Evaluating ${#SITES[@]} candidates (${CAND_SOURCE} list): direct TLS checks, then a real Reality client on a"
            info "separate loopback instance (the running service is not touched):"
        fi
        reality_evaluate "${SITES[@]}"
        reality_choose "${PREV_SITE}"
        selection_json > "${TMPD}/selection.json"
        install -m 600 "${TMPD}/selection.json" "${SELECTION_FILE}"
        info "Decision: ${R_DECISION}"
        if [[ -n "${R_TOP3}" ]]; then info "Top 3: ${R_TOP3}"; fi
        if [[ -n "${R_CHOSEN}" && "${R_CHOSEN}" == "${PREV_SITE}" ]]; then
            reality_keep "${PREV_SITE}"
            if (( REALITY_OK == 1 )); then
                REALITY_VPS="verified"; ok "VLESS Reality works on ${REALITY_PORT}/TCP, masked as ${R_SITE}"
            else
                REALITY_VPS="failed"; warn "The VLESS Reality check failed; kept the previous settings (${R_SITE})."
            fi
        elif [[ -n "${R_CHOSEN}" ]]; then
            # A node that already works tries only the chosen site; a fresh node may fall back to the next best.
            TRY=("${R_CHOSEN}")
            if [[ -z "${PREV_SITE}" ]]; then
                for s in ${R_TOP3}; do [[ " ${TRY[*]} " == *" ${s} "* ]] || TRY+=("${s}"); done
            fi
            for s in "${TRY[@]}"; do
                reality_switch "${s}"
                if (( SWITCH_OK == 1 )); then REALITY_OK=1; break; fi
                ROLLBACKS+=("reality: ${s} passed the isolated test but failed on the production port; previous state restored")
                warn "${s} did not work on the production port ${REALITY_PORT}; previous state restored."
            done
            if (( REALITY_OK == 1 )); then
                REALITY_VPS="verified"
                ok "VLESS Reality works on ${REALITY_PORT}/TCP, masked as ${R_SITE}"
                if [[ -n "${PREV_SITE}" && "${R_SITE}" != "${PREV_SITE}" ]]; then
                    CHANGES+=("reality: SNI ${PREV_SITE} -> ${R_SITE} (UUID, keys and shortId unchanged)")
                    LINKS_CHANGED+=("vless: only sni / server_name changes to ${R_SITE}")
                    warn "Reality site changed: ${PREV_SITE} -> ${R_SITE}. On the clients change only sni (server_name) of"
                    warn "the VLESS link; UUID, public key and shortId stay. Hysteria and TrustTunnel are not affected."
                elif [[ -z "${PREV_SITE}" ]]; then
                    CHANGES+=("reality: new node on ${R_SITE}")
                fi
            elif [[ -n "${PREV_SITE}" ]]; then
                R_SITE="${PREV_SITE}"
                reality_verify_production "${R_SITE}"
                if [[ "${RP_STATUS}" == "ok" ]]; then
                    REALITY_OK=1; REALITY_VPS="verified"; firewall_checkpoint
                else
                    REALITY_VPS="failed"; firewall_restore_reality
                fi
                warn "The VLESS Reality check failed; kept the previous settings (${R_SITE})."
            elif [[ -s "${XRAY_STATE}" && -s "${XRAY_DIR}/config.json" ]]; then
                # VT_RECONFIGURE=1 on a working node: the old node came back, keep it on
                SAVED_RECONF="${VT_RECONFIGURE}"; VT_RECONFIGURE=0; load_reality_state; VT_RECONFIGURE="${SAVED_RECONF}"
                REALITY_VPS="failed"
                warn "The new Reality settings did not work; the previous node (${R_SITE}, old keys) was restored."
            else
                R_SITE=""; REALITY_VPS="failed"
            fi
        elif [[ -n "${PREV_SITE}" ]]; then
            R_SITE="${PREV_SITE}"
            reality_verify_production "${R_SITE}"
            if [[ "${RP_STATUS}" == "ok" ]]; then
                REALITY_OK=1; REALITY_VPS="verified"; firewall_checkpoint
            else
                REALITY_VPS="failed"; firewall_restore_reality
            fi
            warn "No candidate passed; kept the previous settings (${R_SITE})."
            if [[ -n "${REALITY_SNI}" ]]; then
                ROLLBACKS+=("reality: the requested site ${REALITY_SNI} did not pass the checks; ${PREV_SITE} kept")
            fi
        fi
        if [[ -z "${R_SITE}" ]]; then
            systemctl disable --now xray.service >/dev/null 2>&1 || true
            apply_firewall 0
            warn "VLESS Reality did not work with any site (${SITES[*]}); the service was stopped and TCP ${REALITY_PORT} closed, continuing with Hysteria."
        fi
    fi
fi
