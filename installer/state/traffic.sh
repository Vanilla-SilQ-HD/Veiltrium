# ---- Traffic counters ---------------------------------------------------------
# The proxies count per client: Hysteria (GET /traffic?clear=1 on 127.0.0.1, secret header), Xray
# (api statsquery -reset, StatsService on 127.0.0.1) and TrustTunnel (per-user totals, /clients on
# 127.0.0.1: lifetime totals of the process). A restart resets them, so they are read every 5 minutes
# (veiltrium-traffic.timer) and right before a restart, and added to TRAFFIC_FILE (root only):
#   {schema, since, updated_at,
#    clients: {NAME: {up, down, last_seen, by_protocol: {hysteria2|vless|trusttunnel|amneziawg: {up, down}}}},
#    daily:   {YYYY-MM-DD: {NAME: {up, down}}}      (the last 90 days),
#    tt_raw:  {NAME: {up, down}}}                   (the last TrustTunnel totals, to get deltas)
# up = from the client, down = to the client. No secrets and no client addresses are stored.
TRAFFIC_KEEP_DAYS=90

# The names a counter may belong to: main and the added clients (from their files).
traffic_known_names() {
    local f n
    printf 'main\n'
    for f in "${CLIENTS_DIR}"/*.env; do
        [[ -f "${f}" ]] || continue
        n="${f##*/}"; n="${n%.env}"
        if [[ "${n}" =~ ${CLIENT_RE} && "${n}" != "main" ]]; then printf '%s\n' "${n}"; fi
    done | LC_ALL=C sort
    return 0
}

# Where the statistics endpoints are, from the saved state of the protocols (what is running).
# Sets TS_H_PORT, TS_H_SECRET, TS_H_AUTH, TS_R_PORT, TS_T_PORT, TS_T_USER; empty = no counter.
traffic_state() {
    local v
    TS_H_PORT=""; TS_H_SECRET=""; TS_H_AUTH=""; TS_R_PORT=""; TS_T_PORT=""; TS_T_USER=""
    if [[ -s "${HY2_STATE}" ]]; then
        v="$(env_get "${HY2_STATE}" H_STATS_PORT)"
        if [[ "${v}" =~ ^[0-9]{1,5}$ ]]; then TS_H_PORT="${v}"; fi
        v="$(env_get "${HY2_STATE}" H_STATS_SECRET)"
        if [[ "${v}" =~ ^[0-9a-f]{48}$ ]]; then TS_H_SECRET="${v}"; fi
        TS_H_AUTH="$(env_get "${HY2_STATE}" H_AUTH)"
    fi
    if [[ -z "${TS_H_PORT}" || -z "${TS_H_SECRET}" ]]; then TS_H_PORT=""; TS_H_SECRET=""; fi
    if [[ -s "${XRAY_STATE}" ]]; then
        v="$(env_get "${XRAY_STATE}" R_STATS_PORT)"
        if [[ "${v}" =~ ^[0-9]{1,5}$ ]]; then TS_R_PORT="${v}"; fi
    fi
    if [[ -s "${TT_STATE}" ]]; then
        v="$(env_get "${TT_STATE}" T_STATS_PORT)"
        if [[ "${v}" =~ ^[0-9]{1,5}$ ]]; then TS_T_PORT="${v}"; fi
        v="$(env_get "${TT_STATE}" T_USER)"
        if [[ "${v}" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then TS_T_USER="${v}"; fi
    fi
    return 0
}

# Each fetcher prints {"NAME": {"up": N, "down": N}} (bytes since its last reading, TrustTunnel:
# totals), or nothing if the endpoint did not answer. They never fail.
traffic_fetch_hysteria() {
    local out
    [[ -n "${TS_H_PORT}" ]] || return 0
    # the secret goes through stdin (-K -), not the command line
    out="$(printf 'header = "Authorization: %s"\n' "${TS_H_SECRET}" \
        | curl -fsS --max-time 8 -K - "http://127.0.0.1:${TS_H_PORT}/traffic?clear=1" 2>/dev/null || true)"
    # tx = received from the client (up), rx = sent to it (down); with one shared password the id is "user"
    jq -c --arg auth "${TS_H_AUTH}" 'if type == "object" then
            with_entries(select(.value | type == "object")
                | {key: (if $auth != "userpass" and .key == "user" then "main" else .key end),
                   value: {up: (.value.tx // 0), down: (.value.rx // 0)}})
        else empty end' <<<"${out}" 2>/dev/null || true
    return 0
}
traffic_fetch_xray() {
    local out
    [[ -n "${TS_R_PORT}" && -x "${XRAY_BIN}" ]] || return 0
    out="$("${XRAY_BIN}" api statsquery --server="127.0.0.1:${TS_R_PORT}" -pattern 'user>>>' -reset 2>/dev/null || true)"
    # {"stat": [{"name": "user>>>NAME>>>traffic>>>uplink", "value": "123"}]}; zero counters may be missing
    jq -c 'if type == "object" then
            [(.stat // [])[] | select((.name // "") | test("^user>>>[^>]+>>>traffic>>>(uplink|downlink)$"))
                | (.name | split(">>>")) as $n
                | {user: $n[1], dir: $n[3], v: (.value // 0)}]
            | group_by(.user)
            | map({key: .[0].user, value: {
                up: (map(select(.dir == "uplink") | .v) | add // 0),
                down: (map(select(.dir == "downlink") | .v) | add // 0)}})
            | from_entries
        else empty end' <<<"${out}" 2>/dev/null || true
    return 0
}
traffic_fetch_trusttunnel() {
    local out
    [[ -n "${TS_T_PORT}" ]] || return 0
    # /clients: per user, lifetime totals of the process (the addresses in it are not used). Seen from the
    # client: inbound = bytes toward the client (its download), outbound = from it (measured with the
    # v1.1.0 endpoint and client v1.1.11; METRICS.md describes the two the other way round).
    # The main client's login is T_USER.
    out="$(curl -fsS --max-time 8 "http://127.0.0.1:${TS_T_PORT}/clients" 2>/dev/null || true)"
    [[ -n "${out}" ]] || return 0
    jq -c --arg tuser "${TS_T_USER}" 'if type == "array" then
            map(select(.username | type == "string") | {key: (if .username == $tuser then "main" else .username end),
                value: {up: (.outbound // 0), down: (.inbound // 0)}}) | from_entries
        else empty end' <<<"${out}" 2>/dev/null || true
    return 0
}

# The merge: $cur = the file so far, $h / $x = deltas of Hysteria / Xray (or null), $t = TrustTunnel totals
# (or null), $known = the clients that exist, $now / $today / $cutoff = dates. Prints the new file.
# TrustTunnel totals become deltas against tt_raw (a lower total means a restart: it counts from zero).
# shellcheck disable=SC2016
TRAFFIC_MERGE_JQ='
def num: (if type == "number" then . elif type == "string" then (tonumber? // 0) else 0 end) | if . > 0 then floor else 0 end;
def ud($a; $b): {up: (($a.up | num) + ($b.up | num)), down: (($a.down | num) + ($b.down | num))};
def known: with_entries(select(.key | IN($known[])));
def snapshot($latest; $prev):
    def delta($v; $p): ($v|num) as $n | ($p|num) as $base | if $n >= $base then $n-$base else $n end;
    if $latest == null then {raw: $prev, delta: {}} else
      ($latest | known | map_values({up:(.up|num), down:(.down|num)})) as $raw
      | {raw:$raw, delta:($raw | with_entries(.value as $v | ($prev[.key] // {}) as $p |
            .value = {up:delta($v.up; $p.up), down:delta($v.down; $p.down)}))}
    end;
($cur | if type == "object" then . else {} end) as $c
| snapshot($t; ($c.tt_raw // {})) as $tt
| ($ARGS.named.awg // {}) as $a
| snapshot($a.clients; (if $a.instance != null and $a.instance != $c.awg_instance then {} else ($c.awg_raw // {}) end)) as $aw
| {hysteria2: (($h // {}) | known), vless: (($x // {}) | known), trusttunnel: $tt.delta, amneziawg: $aw.delta} as $protos
| (reduce ($protos | to_entries[]) as $p ({};
    reduce ($p.value | to_entries[]) as $e (.;
        if ($e.value.up | num) + ($e.value.down | num) == 0 then . else .[$e.key] = ud(.[$e.key]; $e.value) end))) as $delta
| (reduce ($protos | to_entries[]) as $p (($c.clients // {} | known);
    reduce ($p.value | to_entries[]) as $e (.;
        ($e.value.up | num) as $u | ($e.value.down | num) as $d
        | if $u + $d == 0 then . else
            .[$e.key] = ((.[$e.key] // {}) as $cl | ($cl.by_protocol // {}) as $bp
                | $cl + {up: (($cl.up | num) + $u), down: (($cl.down | num) + $d), last_seen: $now,
                   by_protocol: ($bp + {($p.key): ud($bp[$p.key]; {up: $u, down: $d})})})
          end))) as $clients
| (reduce ($ARGS.named.periods // {} | to_entries[]) as $p ($clients;
    $p.key as $n | $p.value as $ps
    | (.[$n] // {up: 0, down: 0, last_seen: null, by_protocol: {}}) as $cl
    | ($delta[$n] // {up: 0, down: 0}) as $d
    | (($d.up | num) + ($d.down | num)) as $add
    | (if $ps != "" and ($cl.period_start // "") != $ps then 0 else ($cl.period_bytes | num) end) as $base
    | .[$n] = ($cl + {period_start: (if $ps == "" then ($cl.period_start // $today) else $ps end),
                      period_bytes: ($base + $add)}))) as $clients
| (($c.daily // {}) | map_values(known)
    | if ($delta | length) > 0 then .[$today] = (reduce ($delta | to_entries[]) as $e ((.[$today] // {}); .[$e.key] = ud(.[$e.key]; $e.value))) else . end
    | with_entries(select(.key >= $cutoff and (.value | length) > 0))) as $daily
| {schema: "veiltrium-traffic/1", since: ($c.since // $now), updated_at: $now,
   clients: $clients, daily: $daily, tt_raw: $tt.raw, awg_raw: $aw.raw, awg_instance: ($a.instance // $c.awg_instance)}'

# Reads the counters once and adds them to TRAFFIC_FILE. Under its own lock (the timer and an
# install may meet); never fails: a node without counters, or an endpoint that does not answer,
# is skipped.
traffic_collect() {
    command -v jq >/dev/null 2>&1 || return 0
    (
        flock -w 20 6 || exit 0
        traffic_collect_locked
    ) 6>"${TRAFFIC_LOCK}" || true
    return 0
}
traffic_collect_locked() {
    local h x t awg="" cur="{}" now today cutoff known new periods
    traffic_state
    if [[ -s "${AWG_STATS}" ]]; then
        awg="$(jq -ce 'select((.instance|type)=="string" and (.clients|type)=="object")
            | {instance,clients:(.clients|map_values({up,down}))}' "${AWG_STATS}" 2>/dev/null || true)"
    fi
    [[ -n "${TS_H_PORT}${TS_R_PORT}${TS_T_PORT}${awg}" ]] || return 0
    h="$(traffic_fetch_hysteria)"; x="$(traffic_fetch_xray)"; t="$(traffic_fetch_trusttunnel)"
    [[ -n "${h}${x}${t}${awg}" ]] || return 0
    cur="$(traffic_read_file)"
    now="$(date -u +%FT%TZ)"; today="${now%%T*}"
    cutoff="$(date -u -d "${TRAFFIC_KEEP_DAYS} days ago" +%F)"
    known="$(traffic_known_names | jq -R -s -c 'split("\n") | map(select(length > 0))')"
    periods="$(client_periods_json "${today}")"
    new="$(jq -n --slurpfile history <(printf '%s' "${cur}") --argjson awg "${awg:-null}" --argjson h "${h:-null}" --argjson x "${x:-null}" --argjson t "${t:-null}" \
        --argjson known "${known}" --argjson periods "${periods}" --arg now "${now}" --arg today "${today}" --arg cutoff "${cutoff}" \
        '$history[0] as $cur | '"${TRAFFIC_MERGE_JQ}")" || return 0
    traffic_write_file "${new}"
    return 0
}

# The file as JSON; a damaged one is kept as .bad and counting starts again.
traffic_read_file() {
    if [[ -s "${TRAFFIC_FILE}" ]]; then
        if jq -e 'type == "object"' "${TRAFFIC_FILE}" >/dev/null 2>&1; then cat "${TRAFFIC_FILE}"; return 0; fi
        mv -f "${TRAFFIC_FILE}" "${TRAFFIC_FILE}.bad" 2>/dev/null || true
    fi
    printf '{}'
    return 0
}
traffic_write_file() {   # $1 = the document
    install -d -m 700 "$(dirname -- "${TRAFFIC_FILE}")"
    install -m 600 /dev/null "${TRAFFIC_FILE}.new"
    printf '%s\n' "$1" > "${TRAFFIC_FILE}.new"
    mv -f "${TRAFFIC_FILE}.new" "${TRAFFIC_FILE}"
    return 0
}

# Under the traffic lock: $1 = jq program, then its arguments; the file is replaced by the result.
traffic_edit() {
    command -v jq >/dev/null 2>&1 || return 0
    (
        flock -w 20 6 || exit 0
        [[ -s "${TRAFFIC_FILE}" ]] || exit 0
        new="$(jq "${@:2}" "$1" "${TRAFFIC_FILE}")" || exit 0
        traffic_write_file "${new}"
    ) 6>"${TRAFFIC_LOCK}" || true
    return 0
}
# A removed client's counters go with it (a new client of the same name starts at zero).
traffic_forget() {   # $1 = client name
    traffic_edit 'del(.clients[$n]) | .daily |= map_values(del(.[$n])) | .tt_raw |= del(.[$n]) | .awg_raw |= del(.[$n])' --arg n "$1"
}
# All counters to zero (the TrustTunnel baseline stays, or its lifetime totals would count again).
traffic_reset() {
    traffic_collect
    traffic_edit '.clients = {} | .daily = {} | .since = $now | .updated_at = $now' --arg now "$(date -u +%FT%TZ)"
}

# The counters as one JSON document, no secrets: every client that exists is listed (zeros if unseen).
traffic_doc() {
    local known cur
    known="$(traffic_known_names | jq -R -s -c 'split("\n") | map(select(length > 0))')"
    cur="$(traffic_read_file)"
    jq --argjson known "${known}" '
        . as $cur | ($cur.clients // {}) as $c
        | ($known | map({key: ., value: ($c[.] // {up: 0, down: 0, last_seen: null, by_protocol: {}})}) | from_entries) as $clients
        | {schema: "veiltrium-traffic/1", since: ($cur.since // null), updated_at: ($cur.updated_at // null),
           totals: {up: ([$clients[].up] | add // 0), down: ([$clients[].down] | add // 0)},
           clients: $clients, daily: ($cur.daily // {})}' <<<"${cur}"
}
traffic_client_json() {   # $1 = client name -> {up, down, last_seen, by_protocol}
    traffic_doc | jq -c --arg n "$1" '.clients[$n] // {up: 0, down: 0, last_seen: null, by_protocol: {}}'
}
traffic_totals_json() {   # for --status
    traffic_doc | jq -c '{up: .totals.up, down: .totals.down, since, updated_at}'
}

# 1536 -> "1.5 KiB"
bytes_h() {
    awk -v b="${1:-0}" 'BEGIN { split("B KiB MiB GiB TiB PiB", u, " "); i = 1
        while (b >= 1024 && i < 6) { b /= 1024; i++ }
        if (i == 1) printf "%d %s", b, u[i]; else printf "%.1f %s", b, u[i] }'
}

# --traffic: take the counters now, then show them.
traffic_show() {
    local doc name up down seen
    traffic_collect
    doc="$(traffic_doc)"
    if [[ -n "${JSON_OUT}" ]]; then printf '%s\n' "${doc}" | json_emit; return 0; fi
    traffic_state
    printf '\nTraffic of %s since %s (up = from the client, down = to the client):\n' "${LABEL}" \
        "$(jq -r '.since // "the first reading"' <<<"${doc}")"
    printf '  %-24s %-12s %-12s %s\n' client up down "last seen"
    while IFS=$'\t' read -r name up down seen; do
        printf '  %-24s %-12s %-12s %s\n' "${name}" "$(bytes_h "${up}")" "$(bytes_h "${down}")" "${seen}"
    done < <(jq -r '.clients | to_entries | sort_by(.key) | .[] | [.key, .value.up, .value.down, (.value.last_seen // "-")] | @tsv' <<<"${doc}")
    printf '  %-24s %-12s %-12s\n' total "$(bytes_h "$(jq -r '.totals.up' <<<"${doc}")")" "$(bytes_h "$(jq -r '.totals.down' <<<"${doc}")")"
    if [[ -z "${TS_H_PORT}" && -z "${TS_R_PORT}" && -z "${TS_T_PORT}" && ! -s "${AWG_STATS}" ]]; then
        info "No counters are running on this node yet: run the installer once (bash $0) to enable them."
    else
        info "Counters: Hysteria $([[ -n "${TS_H_PORT}" ]] && echo on || echo off), VLESS Reality $([[ -n "${TS_R_PORT}" ]] && echo on || echo off), TrustTunnel $([[ -n "${TS_T_PORT}" ]] && echo on || echo off), AmneziaWG $([[ -s "${AWG_STATS}" ]] && echo on || echo off); read every 5 minutes."
    fi
    return 0
}

# The statistics endpoints of the installed node answer (the install check). Warnings only.
traffic_endpoints_check() {
    local out
    traffic_state
    if [[ -n "${TS_H_PORT}" ]]; then
        out="$(printf 'header = "Authorization: %s"\n' "${TS_H_SECRET}" \
            | curl -fsS --max-time 8 -K - "http://127.0.0.1:${TS_H_PORT}/traffic" 2>/dev/null || true)"
        if jq -e 'type == "object"' <<<"${out}" >/dev/null 2>&1; then ok "Traffic counters: Hysteria"
        else warn "Traffic counters: the Hysteria statistics endpoint did not answer"; fi
    fi
    if [[ -n "${TS_R_PORT}" ]]; then
        if "${XRAY_BIN}" api statsquery --server="127.0.0.1:${TS_R_PORT}" -pattern 'user>>>' >/dev/null 2>&1; then ok "Traffic counters: VLESS Reality"
        else warn "Traffic counters: the Xray statistics endpoint did not answer"; fi
    fi
    if [[ -n "${TS_T_PORT}" ]]; then
        if curl -fsS --max-time 8 -o /dev/null "http://127.0.0.1:${TS_T_PORT}/clients" 2>/dev/null; then ok "Traffic counters: TrustTunnel"
        else warn "Traffic counters: the TrustTunnel metrics endpoint did not answer"; fi
    fi
    return 0
}
