# ---- What Russia sees ----------------------------------------------------------
# Domains blocked by the RKN (public curated lists). Sets RU_BL_STATE (ok|unchecked);
# ${TMPD}/ru-blocked holds one lower-case domain per line.
load_ru_blocklist() {
    local u
    RU_BL_STATE="unchecked"
    : > "${TMPD}/ru-blocked"
    for u in ${RU_BLOCKLISTS}; do
        if curl -fsSL --proto '=https' --max-time 30 --max-filesize 20000000 "${u}" -o "${TMPD}/ru-list" 2>/dev/null; then
            tr 'A-Z' 'a-z' < "${TMPD}/ru-list" | sed 's/\r$//; s/^\.//; s/^[[:space:]]*//; s/[[:space:]]*$//' \
                | grep -E '^[a-z0-9.-]+$' >> "${TMPD}/ru-blocked" || true
        fi
    done
    rm -f "${TMPD}/ru-list"
    if [[ "$(wc -l < "${TMPD}/ru-blocked")" -ge 50 ]]; then RU_BL_STATE="ok"; else : > "${TMPD}/ru-blocked"; fi
    return 0
}

# $1 = domain: true if it or a parent domain is on the list (call it in an if).
ru_blocked() {
    local d="${1,,}"
    [[ -s "${TMPD}/ru-blocked" ]] || return 1
    while :; do
        if grep -qxF "${d}" "${TMPD}/ru-blocked"; then return 0; fi
        [[ "${d}" == *.* ]] || return 1
        d="${d#*.}"
    done
}

# Globalping (https://globalping.io): probes in Russian networks ping the server's address
# (ICMP) and connect to its TCP ports. Two probes at MTS, two at Rostelecom (home providers),
# four anywhere in Russia. A ban of the address shows as no answer at all. It says nothing
# about the protocols themselves (DPI): that shows only in a real client.
GLOBALPING_API="https://api.globalping.io/v1/measurements"
GP_LOCATIONS='[{"asn":8359,"limit":2},{"asn":12389,"limit":2},{"country":"RU","limit":4}]'

gp_start() {   # $1 = ICMP|TCP, $2 = port (TCP) -> prints the measurement id, nothing on failure
    local body
    body="$(jq -nc --arg ip "${PUBLIC_IP}" --argjson loc "${GP_LOCATIONS}" --arg proto "$1" --arg port "${2:-0}" \
        '{type: "ping", target: $ip, locations: $loc,
          measurementOptions: ({packets: 3} + (if $proto == "TCP" then {protocol: "TCP", port: ($port | tonumber)} else {} end))}')"
    curl -fsS --proto '=https' --connect-timeout 10 --max-time 20 -X POST -H 'Content-Type: application/json' -d "${body}" "${GLOBALPING_API}" 2>/dev/null \
        | jq -r '.id // empty' 2>/dev/null || true
    return 0
}

GP_DEADLINE=0   # SECONDS value by which all the waits of one check must be over
gp_wait() {   # $1 = id, $2 = file for the finished measurement (left absent if it never finishes)
    [[ "$1" =~ ^[A-Za-z0-9_-]{8,64}$ ]] || return 0
    while (( SECONDS < GP_DEADLINE )); do
        if curl -fsS --proto '=https' --connect-timeout 10 --max-time 15 "${GLOBALPING_API}/$1" -o "$2.tmp" 2>/dev/null \
            && jq -e '.status == "finished"' "$2.tmp" >/dev/null 2>&1; then
            mv -f "$2.tmp" "$2"
            return 0
        fi
        sleep 2
    done
    rm -f "$2.tmp"
    return 0
}

# The summary of the finished measurements (files; absent = not run) as JSON on stdout.
# $1 = ICMP, $2 = TCP to the Reality port, $3 = TCP to the TrustTunnel port, $4 / $5 = those ports.
russia_summary() {
    jq -n --arg now "$(date -u +%FT%TZ)" --arg server "${PUBLIC_IP}" --arg rport "${4:-0}" --arg tport "${5:-0}" \
        --argjson icmp "$(cat "$1" 2>/dev/null || echo null)" \
        --argjson tr "$(cat "$2" 2>/dev/null || echo null)" \
        --argjson tt "$(cat "$3" 2>/dev/null || echo null)" '
        def probes($m): if $m == null then [] else
            [$m.results[]? | {network: (.probe.network // "?"), asn: .probe.asn, city: (.probe.city // ""),
                              ok: ((.result.stats.rcv // 0) > 0)}] end;
        def tally($m): probes($m) | {ok: (map(select(.ok)) | length), total: length, probes: .};
        {schema: "veiltrium-russia/1", checked_at: $now, server: $server, source: "Globalping (globalping.io)",
         icmp: tally($icmp),
         tcp_reality: (if $tr == null then null else tally($tr) + {port: ($rport | tonumber)} end),
         tcp_trusttunnel: (if $tt == null then null else tally($tt) + {port: ($tport | tonumber)} end)}
        | ([.icmp, .tcp_reality, .tcp_trusttunnel] | map(select(. != null))) as $all
        | . + {networks: ([$all[].probes[].network] | unique),
               verdict: (if ($all | map(.total) | add // 0) == 0 then "unchecked"
                         elif ($all | map(.ok) | add) == 0 then "blocked"
                         elif ($all | all(.ok == .total)) then "reachable"
                         else "partly" end)}'
}

# $1 = the saved russia.json (may be absent), $2 = a new result -> the new result with
# previous_verdict and bad_streak: checks in a row that were partly or blocked (reachable
# resets it; unchecked, where Globalping did not answer, keeps it).
russia_streak_merge() {
    local old
    old="$(jq -c . "$1" 2>/dev/null || true)"
    jq --argjson old "${old:-null}" '
        . + {previous_verdict: ($old.verdict // null),
             bad_streak: (if .verdict == "reachable" then 0
                          elif .verdict == "unchecked" then ($old.bad_streak // 0)
                          else (($old.bad_streak // 0) + 1) end)}' "$2"
}

# Runs the check (GLOBALPING=1 or $1 = force), saves ${RUSSIA_FILE}, prints one line.
# Sets RU_VERDICT (reachable|partly|blocked|unchecked|off).
russia_check() {
    local id_i id_r="" id_t="" rport="" tport="" line
    RU_VERDICT="off"
    if [[ "${GLOBALPING}" != "1" && "${1:-}" != "force" ]]; then
        info "Reachability from Russia: not checked (GLOBALPING=0)"
        return 0
    fi
    rm -f "${TMPD}"/gp-*.json
    GP_DEADLINE=$(( SECONDS + 120 ))   # the probes answer within seconds; a stalled API does not hold the install
    id_i="$(gp_start ICMP)"
    if [[ -n "${R_SITE:-}" ]]; then rport="${REALITY_PORT}"; id_r="$(gp_start TCP "${rport}")"; fi
    if [[ -n "${T_SNI:-}" && "${TT_ENABLE}" == "1" ]]; then tport="${TT_PORT}"; id_t="$(gp_start TCP "${tport}")"; fi
    gp_wait "${id_i}" "${TMPD}/gp-icmp.json"
    if [[ -n "${id_r}" ]]; then gp_wait "${id_r}" "${TMPD}/gp-tcp-r.json"; fi
    if [[ -n "${id_t}" ]]; then gp_wait "${id_t}" "${TMPD}/gp-tcp-t.json"; fi
    russia_summary "${TMPD}/gp-icmp.json" "${TMPD}/gp-tcp-r.json" "${TMPD}/gp-tcp-t.json" "${rport}" "${tport}" \
        > "${TMPD}/russia.json" || true
    RU_VERDICT="$(jq -r '.verdict // "unchecked"' "${TMPD}/russia.json" 2>/dev/null || echo unchecked)"
    # Diagnosis is read-only: use the fresh file in TMPD, but do not replace state or alert.
    if [[ "${MODE}" != "diagnose" ]]; then
        install -d -m 700 "${STATE_DIR}"
        # A check that got no answer from the API (down, rate limit) does not replace the last real result.
        if [[ -s "${TMPD}/russia.json" ]] && { [[ "${RU_VERDICT}" != "unchecked" ]] || [[ ! -s "${RUSSIA_FILE}" ]]; }; then
            if russia_streak_merge "${RUSSIA_FILE}" "${TMPD}/russia.json" > "${TMPD}/russia.merged" 2>/dev/null && [[ -s "${TMPD}/russia.merged" ]]; then
                mv -f "${TMPD}/russia.merged" "${TMPD}/russia.json"
            fi
            install -m 600 "${TMPD}/russia.json" "${RUSSIA_FILE}"
            if (( A_ENABLED == 1 )) && [[ "${RU_VERDICT}" != "unchecked" ]]; then
                alert_russia_eval "${RU_VERDICT}" "$(jq -r '.bad_streak // 0' "${RUSSIA_FILE}" 2>/dev/null || echo 0)" \
                    "$(jq -r '(.networks // []) | join(", ")' "${RUSSIA_FILE}" 2>/dev/null || true)"
            fi
        fi
    fi
    line="$(jq -r '"ping \(.icmp.ok)/\(.icmp.total)"
        + (if .tcp_reality then ", TCP \(.tcp_reality.port) \(.tcp_reality.ok)/\(.tcp_reality.total)" else "" end)
        + (if .tcp_trusttunnel then ", TCP \(.tcp_trusttunnel.port) \(.tcp_trusttunnel.ok)/\(.tcp_trusttunnel.total)" else "" end)
        + " (" + (.networks | join(", ")) + ")"' "${TMPD}/russia.json" 2>/dev/null || true)"
    case "${RU_VERDICT}" in
        reachable) ok "Reachable from Russia (Globalping probes): ${line}" ;;
        partly) ok "Reachable from Russia, with some probes failing: ${line}" ;;
        blocked)
            warn "NOT reachable from any Russian network (Globalping): ${line}"
            warn "The server's address looks blocked in Russia: ask the hoster for another IP address." ;;
        *) info "Reachability from Russia: not checked (Globalping did not answer; try later: bash $0 --check-russia)" ;;
    esac
    return 0
}
