# Connection details of client $1 as JSON; secrets included (root and the panel only).
# $2 = its tt:// link ("" = none), $3 = the tt:// links of the standby servers (one per line).
# With standby servers the document gains "standby" (the addresses) and per protocol
# standby_links, standby_outbounds (outbounds + a urltest group) and a longer awg_group.
# subscription_base64 (string) and singbox_profile (object) are null for a disabled client.
client_json() {
    local b="${TMPD}/export-client" sub_b64
    local config=/dev/null direct=/dev/null tt=/dev/null tt_ru=/dev/null ipfile=/dev/null split=/dev/null
    client_creds "$1"
    if client_is_disabled "$1"; then
        jq -n --arg name "$1" --arg created "${CC_CREATED}" --arg label "${LABEL}" --arg server "${HOST}" \
            --argjson lim "$(client_limits_json "$1")" --argjson tr "$(traffic_client_json "$1")" '
            {schema:"veiltrium-client/1", name:$name, main:false, created:$created, node_name:$label, server:$server,
             hysteria2:null, vless:null, trusttunnel:null, subscription_base64:null, singbox_profile:null, traffic:$tr} + $lim'
        return
    fi
    # A single source for the CLI, the web panel and the downloaded profiles.
    # Large CIDR lists and private keys never go in the process argument list.
    profile_file "${b}.json" client_singbox_full_json "$1"
    profile_file "${b}.links" client_sub_links "$1"
    sub_b64="$(client_sub_b64 "$1")"
    write_tunnel_profiles "${b}" "$1" "$2"
    if (( AWG_ACTIVE )); then config="${b}.awg.conf"; fi
    if [[ -s "${b}.tt.toml" ]]; then tt="${b}.tt.toml"; fi
    if (( RU_READY )); then
        profile_file "${b}.direct" singbox_routes < "${b}.json"
        split="${b}.direct"
        if (( AWG_ACTIVE )); then
            direct="${b}.awg.ru.conf"
            profile_file "${b}.ips" amnezia_exclusions
            ipfile="${b}.ips"
        fi
        if [[ -s "${b}.tt.ru.toml" ]]; then tt_ru="${b}.tt.ru.toml"; fi
    fi
    jq -n --arg name "$1" --arg created "${CC_CREATED}" --arg label "${LABEL}" --arg server "${HOST}" \
        --slurpfile direct "${split}" --arg cert "${CERT_SHA}" --slurpfile full "${b}.json" \
        --rawfile links "${b}.links" --rawfile tt <(printf '%s' "$2") --rawfile tt_sb <(printf '%s' "${3:-}") \
        --rawfile sub_b64 <(printf '%s' "${sub_b64}") --rawfile awg "${config}" --rawfile awg_ru "${direct}" \
        --rawfile ttc "${tt}" --rawfile ttc_ru "${tt_ru}" --slurpfile ips "${ipfile}" \
        --argjson feed "$(feed_status "$1")" \
        --argjson routing "$(routing_json)" --argjson lim "$(client_limits_json "$1")" \
        --argjson traffic "$(traffic_client_json "$1")" '
        def lines: split("\n") | map(select(length > 0));
        def standbys($list; $links; $tag):
            if ($list|length) < 2 then {} else
              {standby_links: $links[1:], standby_outbounds: ($list[1:] +
                [($full[0].outbounds[] | select(.tag=="auto") | .tag = ("Veiltrium-auto-" + $tag) | .outbounds = ($list | map(.tag)))])}
            end;
        $full[0].outbounds as $ob
        | ($ob | map(select(.type=="hysteria2"))) as $hy
        | ($ob | map(select(.type=="vless"))) as $v
        | ($links | lines) as $all
        | $direct[0] as $split
        | {schema: "veiltrium-client/1", name: $name, main: ($name == "main"),
           created: (if $created == "" then null else $created end), node_name: $label, server: $server}
         + (if ($hy | length) > 1 then {standby: ($hy[1:]|map(.server))} else {} end)
         + $lim
         + {hysteria2: ({link: $all[0], auth: $hy[0].password, sni: $hy[0].tls.server_name, port: $hy[0].server_port, pin_sha256: $cert,
            outbound: $hy[0],
            awg_group: ($hy | map(.tag |= sub("^hy2"; "Veiltrium") | del(.tls.insecure)))}
            + standbys($hy; ($all | map(select(startswith("hysteria2://")))); "hy2")),
           vless: (if ($v|length)==0 then null else
             ($all | map(select(startswith("vless://")))) as $vl
             | {link:$vl[0], sni:$v[0].tls.server_name, port:$v[0].server_port, outbound:$v[0]} + standbys($v; $vl; "reality") end),
           trusttunnel: (if $tt == "" then null else ({link: $tt}
            + (if ($hy | length)>1 then {standby_links: ($tt_sb|lines)} else {} end)
            + (if $ttc!="" then {config:$ttc, config_ru:(if $ttc_ru!="" then $ttc_ru else null end)} else {} end)) end),
           subscription_base64: (if $sub_b64 == "" then null else $sub_b64 end),
           singbox_profile: ($split // $full[0]),
           traffic: $traffic}
         + (if $split!=null then {singbox_full:$full[0]} else {} end)
         + (if $feed!=null then {subscription:$feed} else {} end)
         + (if $routing.requested then {routing:$routing} else {} end)
         + (if $awg!="" then {amneziawg:{config:$awg, config_ru:(if $awg_ru!="" then $awg_ru else null end), ip_list:($ips[0] // null)}} else {} end)'
}

# The clients of the node as JSON (no secrets).
clients_json() {
    local i trc
    trc="$(traffic_doc | jq -c '.clients')"
    {
        printf 'main\t\t%s\n' "$(client_limits_json main "${trc}")"
        for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
            printf '%s\t%s\t%s\n' "${CL_NAMES[i]}" "${CL_CREATED[i]}" "$(client_limits_json "${CL_NAMES[i]}" "${trc}")"
        done
    } | jq -R -s --argjson awg "${AWG_ACTIVE}" --arg label "${LABEL}" --arg server "${PUBLIC_IP}" --arg auth "${H_AUTH}" \
        --argjson standby "$(jq -nc '$ARGS.positional' --args "${STANDBY[@]+"${STANDBY[@]}"}")" \
        --slurpfile counters <(printf '%s' "${trc}") '
        $counters[0] as $tr | split("\n") | map(select(length > 0) | split("\t")) |
        {schema: "veiltrium-clients/1", amneziawg: ($awg==1), node_name: $label, server: $server, hysteria_auth: $auth, standby: $standby,
         clients: map({name: .[0], main: (.[0] == "main"), created: (if (.[1] // "") == "" then null else .[1] end),
            traffic: ($tr[.[0]] // {up: 0, down: 0, last_seen: null, by_protocol: {}})} + (.[2] | fromjson))}'
}

# State and limits of client $1 as JSON (no secrets): state, reason, limit (bytes), expires,
# reset, period_start and period_bytes (null without a limit or reset). $2 = the "clients" object
# of the traffic document, if the caller has it. "main" is always active and has none.
client_limits_json() {
    local i st="active" rs="" lim="" ex="" rst="none" trc="${2:-}"
    i="$(client_index "$1")"
    if [[ -n "${i}" ]]; then st="${CL_STATE[i]:-active}"; rs="${CL_REASON[i]:-}"; lim="${CL_LIMIT[i]:-}"; ex="${CL_EXPIRES[i]:-}"; rst="${CL_RESET[i]:-none}"; fi
    if [[ -z "${trc}" ]]; then trc="$(traffic_doc | jq -c '.clients')"; fi
    jq -nc --slurpfile counters <(printf '%s' "${trc}") --arg n "$1" --arg st "${st}" --arg rs "${rs}" --arg lim "${lim}" --arg ex "${ex}" --arg rst "${rst}" '
        $counters[0] as $tr | {state: $st, reason: (if $rs == "" then null else $rs end), limit: (if $lim == "" then null else ($lim | tonumber) end),
         expires: (if $ex == "" then null else $ex end), reset: $rst,
         period_start: (if $lim != "" or $rst != "none" then ($tr[$n].period_start // null) else null end),
         period_bytes: (if $lim != "" or $rst != "none" then ($tr[$n].period_bytes // 0) else null end)}'
}

# Server load as a JSON object: load averages (1/5/15 min) and CPU count, memory and the
# disk of / in MiB. Plain /proc and df; a value that cannot be read is 0.
server_load_json() {
    local l1=0 l5=0 l15=0 cpus mt=0 ma=0 dt=0 du=0
    read -r l1 l5 l15 _ < /proc/loadavg 2>/dev/null || true
    cpus="$(nproc 2>/dev/null || echo 1)"
    mt="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null || true)"
    ma="$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null || true)"
    read -r dt du < <(df -Pm / 2>/dev/null | awk 'NR == 2 { print $2, $3 }' || true) || true
    [[ "${l1}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || l1=0
    [[ "${l5}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || l5=0
    [[ "${l15}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || l15=0
    [[ "${cpus}" =~ ^[0-9]+$ ]] || cpus=1
    [[ "${mt:-}" =~ ^[0-9]+$ ]] || mt=0
    [[ "${ma:-}" =~ ^[0-9]+$ ]] || ma=0
    [[ "${dt:-}" =~ ^[0-9]+$ ]] || dt=0
    [[ "${du:-}" =~ ^[0-9]+$ ]] || du=0
    jq -nc --argjson l1 "${l1}" --argjson l5 "${l5}" --argjson l15 "${l15}" --argjson cpus "${cpus}" \
        --argjson mt "${mt}" --argjson ma "${ma}" --argjson dt "${dt}" --argjson du "${du}" \
        '{cpus: $cpus, load: {m1: $l1, m5: $l5, m15: $l15},
          memory_mb: {total: $mt, used: (if $mt > $ma then $mt - $ma else 0 end)},
          disk_mb: {total: $dt, used: $du}}'
}

# A fast overview of the node: no network tests, no secrets.
status_json() {
    local svc st="" vh vx vt os report n scan ru tr
    local -a services=(hysteria-server xray trusttunnel)
    if (( AWG_ACTIVE )); then services+=(veiltrium-awg); fi
    if (( SUB_ACTIVE )); then services+=(veiltrium-feeds veiltrium-feeds-refresh.timer); fi
    for svc in "${services[@]}"; do
        st+="${svc}=$(systemctl is-active "${svc}" 2>/dev/null || true)"$'\n'
    done
    vh="$("${HY2_BIN}" version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
    vx="$("${XRAY_BIN}" version 2>/dev/null | awk 'NR == 1 { print "v" $2 }' || true)"
    vt="$("${TT_BIN}" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
    os="$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}" || true)"
    report="$(jq -c '{generated_at, mode, reality: .reality.vps, hysteria2: .hysteria2.vps,
        trusttunnel_h2: .trusttunnel.h2.vps, trusttunnel_h3: .trusttunnel.h3.vps}' "${REPORT_FILE}" 2>/dev/null || true)"
    tr="$(traffic_totals_json 2>/dev/null || true)"
    n="$(count_clients)"
    ru="$(jq -c '{verdict, checked_at, networks, bad_streak: (.bad_streak // 0), previous_verdict, icmp: (.icmp | {ok, total}),
        tcp_reality: (.tcp_reality | if . then {ok, total, port} else null end),
        tcp_trusttunnel: (.tcp_trusttunnel | if . then {ok, total, port} else null end)}' "${RUSSIA_FILE}" 2>/dev/null || true)"
    scan="$(nft -j list set inet veiltrium scanners4 2>/dev/null \
        | jq '[.nftables[] | select(.set) | (.set.elem // []) | length] | add // 0' 2>/dev/null || echo 0)"
    jq -n --arg now "$(date -u +%FT%TZ)" --arg version "${SCRIPT_VERSION}" --arg label "${LABEL}" \
        --arg ssh "${SSH_PORTS[*]}" --arg scan "${scan:-0}" \
        --arg f2b "$(systemctl is-active fail2ban 2>/dev/null || true)" \
        --arg fw "$(nft list table inet veiltrium >/dev/null 2>&1 && echo 1 || echo 0)" \
        --arg server "${PUBLIC_IP}" --arg os "${os}" --arg uptime "$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)" \
        --arg reboot "$([[ -f /run/reboot-required ]] && echo 1 || echo 0)" --arg st "${st}" \
        --argjson awg "$(awg_status_json)" --argjson routing "$(routing_json)" \
        --arg vh "${vh}" --arg vx "${vx}" --arg vt "${vt:+v${vt}}" --arg n "${n}" --arg h_auth "${H_AUTH}" \
        --arg r_site "${R_SITE}" --arg r_port "${REALITY_PORT}" --arg r_mts "$(mts_status reality "${R_SITE:-none}")" \
        --arg h_sni "${H_SNI}" --arg h_port "${HY2_PORT}" --arg h_mts "$(mts_status hysteria2 "${H_SNI:-none}")" \
        --arg t_sni "${T_SNI}" --arg t_port "${TT_PORT}" --arg t2 "$(mts_status tt_h2 "${T_SNI:-none}")" \
        --arg t3 "$(mts_status tt_h3 "${T_SNI:-none}")" --argjson report "${report:-null}" --argjson ru "${ru:-null}" \
        --arg h_at "$(mts_checked_at hysteria2 "${H_SNI:-none}")" --arg r_at "$(mts_checked_at reality "${R_SITE:-none}")" \
        --arg t2_at "$(mts_checked_at tt_h2 "${T_SNI:-none}")" --arg t3_at "$(mts_checked_at tt_h3 "${T_SNI:-none}")" \
        --argjson home_age "$((10#${MTS_MAX_AGE_DAYS}))" --argjson standby_sync "$(standby_status_json | jq 'del(.local_receipt)')" \
        --arg globalping "${GLOBALPING}" --arg standby "${N_STANDBY}" --argjson resources "$(server_load_json)" --argjson traffic "${tr:-null}" '
        {schema: "veiltrium-status/1", generated_at: $now, script_version: $version, node_name: $label,
         server: $server, standby: ($standby | split(",") | map(select(length > 0))), standby_sync: $standby_sync,
         home_max_age_days: $home_age,
         os: $os, uptime_seconds: ($uptime | tonumber), reboot_required: ($reboot == "1"),
         resources: $resources,
         services: ($st | split("\n") | map(select(length > 0) | split("=") | {key: .[0], value: .[1]}) | from_entries),
         versions: {hysteria: $vh, xray: $vx, trusttunnel: $vt, amneziawg: $awg.version},
         amneziawg: $awg, routing: $routing,
         clients: {added: ($n | tonumber), hysteria_auth: $h_auth},
         reality: (if $r_site == "" then null else {sni: $r_site, port: ($r_port | tonumber), home_network: $r_mts, home_checked_at: (if $r_at == "" then null else $r_at end)} end),
         hysteria2: {sni: $h_sni, port: ($h_port | tonumber), home_network: $h_mts, home_checked_at: (if $h_at == "" then null else $h_at end)},
         trusttunnel: (if $t_sni == "" then null else
           {hostname: $t_sni, port: ($t_port | tonumber), home_network_h2: $t2, home_network_h3: $t3,
           home_checked_at_h2: (if $t2_at == "" then null else $t2_at end),
           home_checked_at_h3: (if $t3_at == "" then null else $t3_at end)} end),
         protection: {firewall: ($fw == "1"), ssh_ports: ($ssh | split(" ") | map(select(length > 0) | tonumber)),
           scanner_networks: ($scan | tonumber), fail2ban: $f2b},
         last_install_check: $report, russia: $ru, globalping: ($globalping == "1"), traffic: $traffic}'
}
