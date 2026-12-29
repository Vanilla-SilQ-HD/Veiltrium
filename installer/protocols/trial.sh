# ---- Reality trial (extra server names for a home-network probe) ------------
trial_active() { [[ -f "${TRIAL_DROPIN}" ]]; }

# Ends a trial now (also called by the timer, by the next installer run, and at boot nothing
# is left: the drop-in and the config live in /run).
trial_stop() {
    systemctl stop "${TRIAL_UNIT}.timer" >/dev/null 2>&1 || true
    if trial_active || [[ -f "${TRIAL_CONFIG}" ]]; then
        traffic_collect   # the restart resets Xray's counters
        rm -f "${TRIAL_DROPIN}" "${TRIAL_CONFIG}" "${TRIAL_ENV}"
        systemctl daemon-reload
        systemctl restart xray.service || true
        ok "Reality trial ended: the production settings are back."
    fi
    return 0
}

trial_start() {
    local sites="$1" site s
    local -a extra=()
    [[ "${TRIAL_MINUTES}" =~ ^[0-9]{1,3}$ ]] && (( TRIAL_MINUTES >= 5 && TRIAL_MINUTES <= 240 )) \
        || die "--trial-minutes must be 5..240."
    [[ -n "${R_SITE}" && -s "${XRAY_DIR}/config.json" ]] || die "VLESS Reality is not installed or has no site."
    systemctl is-active --quiet xray.service || die "the xray service is not running."
    IFS=',' read -r -a extra <<<"${sites}"
    (( ${#extra[@]} >= 1 && ${#extra[@]} <= 5 )) || die "give 1 to 5 sites: --trial-reality a.com,b.com"
    for s in "${extra[@]}"; do
        [[ "${s}" =~ ${DOMAIN_RE} ]] || die "not a domain name: ${s}"
        [[ "${s}" != "${R_SITE}" ]] || die "${s} is already the production site."
    done
    trial_stop
    TRIAL_STARTING=1
    info "Checking the sites on this server first (isolated, production untouched):"
    for site in "${extra[@]}"; do
        prescreen_site "${site}"
        [[ "${PS_GATE}" == "pass" ]] || die "${site}: ${PS_REASON}"
        reality_isolated_test "${site}"
        [[ "${RT_STATUS}" == "ok" ]] || die "${site}: ${RT_REASON}"
        ok "${site}: TLS ${PS_TLS_MED} ms, Reality ${RT_MED} ms"
    done
    install -d -m 750 -o root -g xray "${RUN_DIR}"
    install -m 640 -o root -g xray /dev/null "${TRIAL_CONFIG}"
    reality_server_json "${TRIAL_CONFIG}" "" "${REALITY_PORT}" "${R_SITE}" "${extra[@]}"
    "${XRAY_BIN}" run -test -c "${TRIAL_CONFIG}" >"${TMPD}/xray-test.log" 2>&1 \
        || { tail -5 "${TMPD}/xray-test.log"; rm -f "${TRIAL_CONFIG}"; die "Xray rejected the trial config."; }
    # The production config is not changed: the trial runs from /run through a runtime drop-in,
    # so a reboot ends it as well.
    cat > "${TRIAL_END}" <<EOF
#!/bin/sh
# veiltrium: end of a Reality trial
rm -f "${TRIAL_DROPIN}" "${TRIAL_CONFIG}" "${TRIAL_ENV}"
systemctl daemon-reload
systemctl restart xray.service
EOF
    chmod 700 "${TRIAL_END}"
    # The end is scheduled first: if this run is killed at any later point, the timer still
    # ends the trial (and a reboot ends it too: everything lives in /run).
    systemctl reset-failed "${TRIAL_UNIT}.timer" "${TRIAL_UNIT}.service" >/dev/null 2>&1 || true
    if ! systemd-run --quiet --unit="${TRIAL_UNIT}" --on-active="${TRIAL_MINUTES}m"             --timer-property=AccuracySec=10s --description="End of the Veiltrium Reality trial"             /bin/sh "${TRIAL_END}"; then
        rm -f "${TRIAL_CONFIG}"
        die "could not schedule the end of the trial; nothing was changed."
    fi
    install -d -m 755 "${TRIAL_DROPIN_DIR}"
    printf '# veiltrium: Reality trial (ends by itself)
[Service]
ExecStart=
ExecStart=%s run -c %s
'         "${XRAY_BIN}" "${TRIAL_CONFIG}" > "${TRIAL_DROPIN}.new"
    mv -f "${TRIAL_DROPIN}.new" "${TRIAL_DROPIN}"
    systemctl daemon-reload
    traffic_collect   # the restart resets Xray's counters
    systemctl restart xray.service || true
    for site in "${R_SITE}" "${extra[@]}"; do
        reality_verify_production "${site}"
        if [[ "${RP_STATUS}" != "ok" ]]; then
            trial_stop
            die "with the trial config, ${site} did not work on port ${REALITY_PORT}; trial ended, production restored."
        fi
    done
    printf 'TRIAL_SITES=%q\nTRIAL_UNTIL=%q\n' "${extra[*]}" "$(( $(date +%s) + TRIAL_MINUTES * 60 ))" > "${TRIAL_ENV}"
    TRIAL_STARTING=0
    ok "Trial running for ${TRIAL_MINUTES} min: port ${REALITY_PORT} also accepts SNI ${extra[*]}"
    info "Production SNI ${R_SITE} keeps working; the target stays ${R_SITE}, so during the trial a"
    info "prober using a trial SNI gets the certificate of ${R_SITE} (a mismatch). Keep trials short."
    info "On the router (home network):  sh keenetic-vpn-probe.sh --reality --trial-sni $(IFS=,; echo "${extra[*]}") --output /opt/tmp/vpn-probe.json"
    info "End it now:  bash $0 --trial-stop"
}

# A name for Hysteria or TrustTunnel that is NOT one of $@ (the Reality site, the
# other protocol's name): their certificates are self-signed, so the name only has to
# be a plausible, reachable, non-blocked site. Deterministic: the first candidate in
# list order that passed the direct checks in this run, else the first that passes
# them now, else the first one not avoided.
pick_independent_sni() {
    local s
    local -a order=()
    if [[ -s "${TMPD}/selection.tsv" ]]; then
        mapfile -t order < <(awk -F'\t' '$7 > 0 { print $2, $1 }' "${TMPD}/selection.tsv" | sort -n -k1,1 | awk '{ print $2 }')
        for s in "${order[@]+"${order[@]}"}"; do
            if ru_blocked "${s}"; then continue; fi
            [[ " $* " == *" ${s} "* ]] || { printf '%s' "${s}"; return 0; }
        done
    fi
    for s in "${CAND_LIST[@]}"; do
        [[ " $* " == *" ${s} "* ]] && continue
        if ru_blocked "${s}"; then continue; fi
        prescreen_site "${s}"
        if [[ "${PS_GATE}" == "pass" ]]; then printf '%s' "${s}"; return 0; fi
    done
    for s in "${CAND_LIST[@]}"; do
        [[ " $* " == *" ${s} "* ]] || { printf '%s' "${s}"; return 0; }
    done
    for s in "${CAND_LIST[@]}"; do
        [[ "${s}" == "${1:-}" ]] || { printf '%s' "${s}"; return 0; }
    done
    # a one-site list: nothing else to choose (reported in step 10/11)
    printf '%s' "${CAND_LIST[0]}"
    return 0
}
