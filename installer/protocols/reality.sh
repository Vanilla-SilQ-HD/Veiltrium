# ---- VLESS Reality ----------------------------------------------------------
# Server config. $1 = file, $2 = listen address ("" = all), $3 = port, $4 = target
# site, $5... = extra server names (a trial). Without extras and listen address
# the text is exactly what earlier versions wrote, so updates do not restart Xray.
reality_server_json() {
    local out="$1" listen="$2" port="$3" site="$4" names n listen_line="" clients i stats_lines="" main_email=""
    local routing_lines="" panel_outbound=""
    shift 4
    names="\"${site}\""
    for n in "$@"; do names+=", \"${n}\""; done
    if [[ -n "${listen}" ]]; then listen_line="    \"listen\": \"${listen}\","$'\n'; fi
    # Traffic counters (production and trial configs only: a test server must not take the port):
    # per-user statistics (email = the client name) and the gRPC StatsService on 127.0.0.1
    # (Xray v26.3.27: api.listen). Nodes without R_STATS_PORT keep the text earlier versions wrote.
    if [[ -n "${R_STATS_PORT}" && -z "${listen}" ]]; then
        stats_lines='  "stats": {},'$'\n'
        stats_lines+="  \"api\": {\"tag\": \"api\", \"listen\": \"127.0.0.1:${R_STATS_PORT}\", \"services\": [\"StatsService\"]},"$'\n'
        stats_lines+='  "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}}},'$'\n'
        main_email=", \"email\": \"main\""
    fi
    # the main client first (as earlier versions wrote it), then the added ones by name
    clients="{\"id\": \"${R_UUID}\", \"flow\": \"xtls-rprx-vision\"${main_email}}"
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then continue; fi
        clients+=", {\"id\": \"${CL_UUID[i]}\", \"flow\": \"xtls-rprx-vision\", \"email\": \"${CL_NAMES[i]}\"}"
    done
    # The panel profile (production and trial configs only): its TCP connections to the panel's port, whatever
    # the address, go to the panel on 127.0.0.1 from PANEL_VPN_SRC. The firewall lets Xray reach the panel
    # from that source address only, and finalRules permits only this loopback target; other private targets
    # stay under Xray's default protection, so no other user or local service is exposed.
    if [[ -n "${R_ADMIN_UUID}" && -z "${listen}" ]]; then
        clients+=", {\"id\": \"${R_ADMIN_UUID}\", \"flow\": \"xtls-rprx-vision\", \"email\": \"${PANEL_VPN_EMAIL}\"}"
        routing_lines="  \"routing\": {\"rules\": [{\"type\": \"field\", \"user\": [\"${PANEL_VPN_EMAIL}\"], \"network\": \"tcp\", \"port\": \"${PANEL_PORT}\", \"outboundTag\": \"panel\"}]},"$'\n'
        panel_outbound=", {\"protocol\": \"freedom\", \"tag\": \"panel\", \"sendThrough\": \"${PANEL_VPN_SRC}\", \"settings\": {\"redirect\": \"127.0.0.1:${PANEL_PORT}\", \"finalRules\": [{\"action\": \"allow\", \"network\": \"tcp\", \"ip\": [\"127.0.0.1\"], \"port\": ${PANEL_PORT}}]}}"
    fi
    cat > "${out}" <<EOF
{
  "log": {"loglevel": "warning"},
${stats_lines}  "inbounds": [{
${listen_line}    "port": ${port},
    "protocol": "vless",
    "settings": {"clients": [${clients}], "decryption": "none"},
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "target": "${site}:443",
        "serverNames": [${names}],
        "privateKey": "${R_PRIV}",
        "shortIds": ["${R_SID}"]
      }
    }
  }],
${routing_lines}  "outbounds": [{"protocol": "freedom", "tag": "direct"}${panel_outbound}]
}
EOF
}

# A real Reality client with a local SOCKS port. $1 = SNI, $2 = address, $3 = port, $4 = SOCKS port.
# RC_UUID: another client's UUID (default: the main client).
reality_client_start() {
    install -m 600 /dev/null "${TMPD}/reality-client.json"
    cat > "${TMPD}/reality-client.json" <<EOF
{"log": {"loglevel": "warning"},
 "inbounds": [{"listen": "127.0.0.1", "port": $4, "protocol": "socks", "settings": {"udp": false}}],
 "outbounds": [{"protocol": "vless",
   "settings": {"vnext": [{"address": "$2", "port": $3,
     "users": [{"id": "${RC_UUID:-${R_UUID}}", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
   "streamSettings": {"network": "tcp", "security": "reality",
     "realitySettings": {"serverName": "$1", "fingerprint": "${REALITY_FP}",
       "publicKey": "${R_PUB}", "shortId": "${R_SID}"}}}]}
EOF
    setpriv --pdeathsig KILL -- "${XRAY_BIN}" run -c "${TMPD}/reality-client.json" >"${TMPD}/reality-client.log" 2>&1 7>&- 9>&- &
    CLIENT_PID=$!
    wait_tcp_port "$4" || true
}
reality_client_stop() { stop_pid "${CLIENT_PID}"; CLIENT_PID=""; rm -f "${TMPD}/reality-client.json"; }

# The panel through VLESS Reality, with a real client of the panel's profile: the panel answers on the
# server's address (401: sign in first), and the main client does not get there. PV_STATUS = ok | fail.
panel_vpn_check() {
    local cport code main
    PV_STATUS="fail"
    cport="$(free_port)"
    RC_UUID="${R_ADMIN_UUID}" reality_client_start "${R_SITE}" 127.0.0.1 "${REALITY_PORT}" "${cport}"
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 --socks5-hostname "127.0.0.1:${cport}" \
        "http://${PUBLIC_IP}:${PANEL_PORT}/api/session" 2>/dev/null || true)"
    reality_client_stop
    cport="$(free_port)"
    reality_client_start "${R_SITE}" 127.0.0.1 "${REALITY_PORT}" "${cport}"
    main="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 --socks5-hostname "127.0.0.1:${cport}" \
        "http://${PUBLIC_IP}:${PANEL_PORT}/api/session" 2>/dev/null || true)"
    reality_client_stop
    if [[ "${code}" == "401" && "${main}" != "401" ]]; then PV_STATUS="ok"; fi
    return 0
}

# What a prober without the key sees on $1:$2 with SNI $3: the real, valid certificate?
fallback_ok() {
    local out
    out="$(timeout 15 openssl s_client -connect "$1:$2" -servername "$3" -verify_hostname "$3" \
        -verify_return_error </dev/null 2>/dev/null || true)"
    [[ "${out}" == *"Verify return code: 0 (ok)"* ]]
}

# Direct checks of a candidate site from this server, before any Reality test.
# Hard gates: IPv4 addresses (all public), on every address (up to 4: CDNs have
# many, and Xray may use any of them) TLS 1.3 with X25519, ALPN h2 and a
# certificate valid for the name; then at least 2 of 3 HTTPS handshakes over h2.
# The HTTP status (200, 202, 301, 403...) is recorded, it is not an error.
# Sets PS_GATE (pass|fail), PS_REASON, PS_IPS, PS_N6, PS_TLS_MED, PS_TLS_SPREAD, PS_TLS_FAIL, PS_HTTP.
prescreen_site() {
    local site="$1" ip out t code ver i
    local -a ips=() times=()
    PS_GATE="fail"; PS_REASON=""; PS_IPS=""; PS_N6=0; PS_TLS_MED=0; PS_TLS_SPREAD=0; PS_TLS_FAIL=0; PS_HTTP=""
    mapfile -t ips < <(getent ahostsv4 "${site}" 2>/dev/null | awk '{print $1}' | sort -u | head -n 4 || true)
    PS_N6="$(getent ahostsv6 "${site}" 2>/dev/null | awk '$1 !~ /^::ffff:/ {print $1}' | sort -u | wc -l || true)"
    if (( ${#ips[@]} == 0 )); then PS_REASON="dns: no IPv4 address"; return 0; fi
    PS_IPS="${ips[*]}"
    for ip in "${ips[@]}"; do
        if ! is_public_ipv4 "${ip}"; then PS_REASON="dns: non-public address ${ip}"; return 0; fi
    done
    for ip in "${ips[@]}"; do
        out="$(timeout 8 openssl s_client -connect "${ip}:443" -servername "${site}" -tls1_3 -groups X25519 \
            -alpn h2 -verify_hostname "${site}" -verify_return_error </dev/null 2>&1 || true)"
        if [[ "${out}" != *"Verify return code: 0 (ok)"* ]]; then
            if [[ "${out}" == *"verify error"* || "${out}" == *"certificate verify failed"* ]]; then
                PS_REASON="certificate is not valid for ${site} at ${ip}"
            elif [[ "${out}" == *CONNECTED* ]]; then
                PS_REASON="no TLS 1.3 with X25519 at ${ip}"
            else
                PS_REASON="no TCP connection to ${ip}:443"
            fi
            return 0
        fi
        if [[ "${out}" != *"ALPN protocol: h2"* ]]; then PS_REASON="no HTTP/2 (ALPN h2) at ${ip}"; return 0; fi
    done
    for i in 1 2 3; do
        out="$(curl -s -o /dev/null --tlsv1.3 --http2 -A 'Mozilla/5.0' --connect-timeout 5 --max-time 8 \
            -w '%{time_appconnect} %{http_code} %{http_version}' "https://${site}/" 2>/dev/null || true)"
        t=""; code=""; ver=""
        read -r t code ver <<<"${out}" || true
        if [[ "${ver}" == "2" ]] && awk -v t="${t:-0}" 'BEGIN { exit !(t > 0) }'; then
            times+=("$(ms "${t}")"); PS_HTTP="${code}"
        else
            PS_TLS_FAIL=$((PS_TLS_FAIL + 1))
        fi
        [[ "${i}" == 3 ]] || sleep 0.2
    done
    if (( ${#times[@]} < 2 )); then PS_REASON="unstable: ${#times[@]} of 3 HTTPS handshakes over h2 succeeded"; return 0; fi
    PS_TLS_MED="$(median "${times[@]}")"
    PS_TLS_SPREAD=$(( $(printf '%s\n' "${times[@]}" | sort -n | tail -n 1) - $(printf '%s\n' "${times[@]}" | sort -n | head -n 1) ))
    PS_GATE="pass"
}

# A throwaway Reality server with the node's own keys and the candidate as target:
# loopback only, unprivileged (nobody), the config with the private key comes
# through stdin. The production service on port ${REALITY_PORT} is not touched.
# Gates: at least 2 of 3 requests through the tunnel, and a prober without the
# key gets the real certificate of the site (fallback).
# Sets RT_STATUS (ok|fail), RT_MED, RT_FAIL, RT_FALLBACK (ok|fail), RT_REASON.
reality_isolated_test() {
    local site="$1" sport cport
    RT_STATUS="fail"; RT_MED=0; RT_FAIL=0; RT_FALLBACK="fail"; RT_REASON=""
    sport="$(free_port)"
    install -m 600 /dev/null "${TMPD}/rt-server.json"
    reality_server_json "${TMPD}/rt-server.json" 127.0.0.1 "${sport}" "${site}"
    if ! "${XRAY_BIN}" run -test -c "${TMPD}/rt-server.json" >"${TMPD}/rt-test.log" 2>&1; then
        RT_REASON="Xray rejected the test config"; rm -f "${TMPD}/rt-server.json"; return 0
    fi
    setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --pdeathsig KILL \
        "${XRAY_BIN}" run -c stdin: < "${TMPD}/rt-server.json" > "${TMPD}/rt-server.log" 2>&1 7>&- 9>&- &
    SERVER_PID=$!
    if ! wait_tcp_port "${sport}"; then
        stop_pid "${SERVER_PID}"; SERVER_PID=""; rm -f "${TMPD}/rt-server.json"
        RT_REASON="the test Reality server did not start"; return 0
    fi
    rm -f "${TMPD}/rt-server.json"
    cport="$(free_port)"
    reality_client_start "${site}" 127.0.0.1 "${sport}" "${cport}"
    tunnel_probe "${cport}" 3
    reality_client_stop
    RT_MED="${TP_MED}"; RT_FAIL="${TP_FAIL}"
    if fallback_ok 127.0.0.1 "${sport}" "${site}"; then RT_FALLBACK="ok"; fi
    stop_pid "${SERVER_PID}"; SERVER_PID=""
    if (( TP_OK < 2 )); then
        RT_REASON="Reality client: ${TP_OK} of 3 requests through the tunnel succeeded"
    elif [[ "${RT_FALLBACK}" != "ok" ]]; then
        RT_REASON="a prober without the key does not get the real certificate of ${site}"
    else
        RT_STATUS="ok"
    fi
    return 0
}

# The production service: a real client on port ${REALITY_PORT}, the SSH of the
# server must stay unreachable through it, and the fallback must show the real site.
# Sets RP_STATUS (ok|fail), RP_MED, RP_FALLBACK, REALITY_SSH_BANNER.
reality_verify_production() {
    local cport
    RP_STATUS="fail"; RP_MED=0; RP_FALLBACK="fail"; REALITY_SSH_BANNER=""
    wait_listening -Htlpn "${REALITY_PORT}" xray || true
    cport="$(free_port)"
    reality_client_start "$1" 127.0.0.1 "${REALITY_PORT}" "${cport}"
    tunnel_probe "${cport}" "${RP_TRIES:-3}"
    # Xray's socks inbound reports success before connecting, so look for the SSH banner instead.
    REALITY_SSH_BANNER="$(curl -s --http0.9 --max-time 6 --socks5-hostname "127.0.0.1:${cport}" \
        "http://127.0.0.1:${SSH_PORTS[0]}/" 2>/dev/null | head -c 64 || true)"
    reality_client_stop
    RP_MED="${TP_MED}"
    if fallback_ok 127.0.0.1 "${REALITY_PORT}" "$1"; then RP_FALLBACK="ok"; fi
    if (( TP_OK >= 1 )); then RP_STATUS="ok"; fi
    return 0
}

# Lower is better. Inputs: TLS median, TLS spread, failed TLS handshakes,
# Reality median, failed Reality requests (all ms or counts), home-network status.
# A verified home-network success is a bonus, a verified failure a penalty (not an
# exclusion: it may be the route or the provider, not the site).
reality_cost() {
    local c=$(( $1 + $2 + 250 * $3 + $4 + 250 * $5 ))
    case "$6" in
        ok) c=$(( c - 200 )) ;;
        fail|degraded|stalled) c=$(( c + 600 )) ;;
    esac
    (( c >= 0 )) || c=0
    printf '%s' "${c}"
}

# Evaluates the sites ($@) one by one; one TSV line per site in ${TMPD}/selection.tsv:
# site order gate reason ipv4 n_ipv6 tls_med tls_spread tls_fail http reality rt_med rt_fail fallback mts cost
reality_evaluate() {
    local site order=0 gate reason mts cost
    : > "${TMPD}/selection.tsv"
    for site in "$@"; do
        order=$((order + 1))
        prescreen_site "${site}"
        if [[ "${PS_GATE}" == "pass" ]] && ru_blocked "${site}"; then
            PS_GATE="fail"; PS_REASON="blocked in Russia (RKN block list)"
        fi
        RT_STATUS="untested"; RT_MED=0; RT_FAIL=0; RT_FALLBACK="untested"; RT_REASON=""
        if [[ "${PS_GATE}" == "pass" && -n "${R_PRIV}" && -x "${XRAY_BIN}" ]]; then reality_isolated_test "${site}"; fi
        mts="$(mts_status reality "${site}")"
        gate="fail"; reason="${PS_REASON}"; cost=-1
        if [[ "${PS_GATE}" == "pass" && "${RT_STATUS}" == "ok" ]]; then
            gate="pass"
            cost="$(reality_cost "${PS_TLS_MED}" "${PS_TLS_SPREAD}" "${PS_TLS_FAIL}" "${RT_MED}" "${RT_FAIL}" "${mts}")"
            info "${site}: pass; TLS ${PS_TLS_MED} ms (spread ${PS_TLS_SPREAD}), Reality ${RT_MED} ms, home network: ${mts}, score ${cost}"
        elif [[ "${PS_GATE}" == "pass" && "${RT_STATUS}" == "untested" ]]; then
            reason="Reality not tested (no Xray keys yet)"
            info "${site}: direct checks pass; TLS ${PS_TLS_MED} ms; ${reason}"
        else
            [[ -n "${reason}" ]] || reason="${RT_REASON}"
            info "${site}: fail; ${reason}"
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "${site}" "${order}" "${gate}" "${reason}" "${PS_IPS}" "${PS_N6}" "${PS_TLS_MED}" \
            "${PS_TLS_SPREAD}" "${PS_TLS_FAIL}" "${PS_HTTP}" "${RT_STATUS}" "${RT_MED}" "${RT_FAIL}" \
            "${RT_FALLBACK}" "${mts}" "${cost}" >> "${TMPD}/selection.tsv"
    done
}

# The sites a re-selection evaluates: the candidate list plus the current site, minus
# the names Hysteria and TrustTunnel use (unless one is the current Reality site, as on
# nodes from before 2026-10-09): the three TLS identities stay apart. Sets SITES.
reality_sites() {   # $1 = current site, $2... = names of the other protocols
    local cur="$1" s
    shift
    SITES=()
    if [[ -n "${cur}" && " ${CAND_LIST[*]} " != *" ${cur} "* ]]; then SITES=("${cur}"); fi
    for s in "${CAND_LIST[@]}"; do
        if [[ "${s}" != "${cur}" && " $* " == *" ${s} "* ]]; then continue; fi
        SITES+=("${s}")
    done
    return 0
}

# Chooses from ${TMPD}/selection.tsv. $1 = current site (may be empty).
# The best score wins, the list order breaks ties; the current site stays while
# it passes and is within 25% (at least 50 points) of the best: no pointless rotation.
# Sets R_CHOSEN (empty if nothing passed), R_DECISION and R_TOP3.
reality_choose() {
    local cur="$1" best_site="" best_cost="" cur_cost="" margin
    R_CHOSEN=""; R_DECISION=""; R_TOP3=""
    read -r best_site best_cost < <(awk -F'\t' '$3 == "pass" { print $16, $2, $1 }' "${TMPD}/selection.tsv" \
        | sort -n -k1,1 -k2,2 | awk 'NR == 1 { print $3, $1 }') || true
    R_TOP3="$(awk -F'\t' '$3 == "pass" { print $16, $2, $1 }' "${TMPD}/selection.tsv" | sort -n -k1,1 -k2,2 \
        | awk 'NR <= 3 { printf "%s%s", (NR > 1 ? " " : ""), $3 }')"
    if [[ -n "${cur}" ]]; then
        cur_cost="$(awk -F'\t' -v s="${cur}" '$1 == s && $3 == "pass" { print $16 }' "${TMPD}/selection.tsv")"
    fi
    if [[ -z "${best_site}" ]]; then
        R_DECISION="no candidate passed the checks"
        return 0
    fi
    if [[ -n "${cur_cost}" ]]; then
        margin=$(( best_cost / 4 )); (( margin >= 50 )) || margin=50
        if (( cur_cost <= best_cost + margin )); then
            R_CHOSEN="${cur}"
            R_DECISION="kept ${cur} (score ${cur_cost}; best ${best_site} ${best_cost}, margin ${margin})"
            return 0
        fi
        R_CHOSEN="${best_site}"
        R_DECISION="switch ${cur} (score ${cur_cost}) -> ${best_site} (score ${best_cost}): better by more than ${margin}"
        return 0
    fi
    R_CHOSEN="${best_site}"
    if [[ -n "${cur}" ]] && awk -F'	' -v s="${cur}" '$1 == s { f = 1 } END { exit !f }' "${TMPD}/selection.tsv"; then
        R_DECISION="switch ${cur} (fails the checks) -> ${best_site} (score ${best_cost})"
    elif [[ -n "${cur}" ]]; then
        R_DECISION="switch ${cur} -> ${best_site} (score ${best_cost}), as requested"
    else
        R_DECISION="chose ${best_site} (score ${best_cost})"
    fi
    return 0
}

# ${TMPD}/selection.tsv -> JSON (no secrets) on stdout
selection_json() {
    jq -R -s --arg chosen "${R_CHOSEN:-}" --arg decision "${R_DECISION:-}" --arg now "$(date -u +%FT%TZ)" '
        split("\n") | map(select(length > 0) | split("\t")) | map({
            site: .[0], order: (.[1] | tonumber), gate: .[2], reason: .[3],
            ipv4: (.[4] | split(" ") | map(select(length > 0))), ipv6_count: (.[5] | tonumber),
            tls_ms_median: (.[6] | tonumber), tls_ms_spread: (.[7] | tonumber), tls_failures: (.[8] | tonumber),
            http_status: .[9], reality: .[10], reality_ms_median: (.[11] | tonumber),
            reality_failures: (.[12] | tonumber), fallback_real_certificate: .[13], home_network: .[14],
            score: (.[15] | tonumber)
        }) | {
            generated_at: $now,
            scoring: "score = tls_median + tls_spread + 250*tls_failures + reality_median + 250*reality_failures - 200 (home network ok) + 600 (home network fail); lower is better; ties: list order; current site kept within max(50, 25%) of the best",
            chosen: $chosen, decision: $decision,
            top3: (map(select(.gate == "pass")) | sort_by(.score, .order) | .[:3] | map(.site)),
            candidates: .
        }' "${TMPD}/selection.tsv"
}
