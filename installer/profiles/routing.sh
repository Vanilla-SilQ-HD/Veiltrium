# ---- Client-side routing ----------------------------------------------------
# Only a validated snapshot may relax the default VPN route. It is local to
# this server, contains no credentials, and is never part of a node export.
load_ru_routes() {
    RU_READY=0; RU_DATE=""
    [[ "${RU_BYPASS}" == 1 && -s "${RU_ROUTES}" ]] || return 0
    RU_DATE="$("${NODE_BIN}" routes-date "${RU_ROUTES}" 2>/dev/null || true)"
    if [[ -n "${RU_DATE}" ]]; then RU_READY=1; fi
    return 0
}

# Fetch into this run's private staging directory. A killed installer must
# not replace the live cache or hold the lock while RIPEstat responds.
start_ru_routes() {
    [[ "${RU_BYPASS}" == 1 ]] || return 0
    local route_file="${TMPD}/ru-routes.json"
    if [[ -s "${RU_ROUTES}" ]] && "${NODE_TOOL}" routes-date "${RU_ROUTES}" >/dev/null 2>&1; then
        install -m 600 "${RU_ROUTES}" "${route_file}"
    fi
    "${NODE_TOOL}" routes "${route_file}" </dev/null >"${TMPD}/ru-routes.log" 2>&1 7>&- 9>&- &
    RU_PID=$!
}

finish_ru_routes() {
    if [[ "${RU_BYPASS}" != 1 ]]; then
        info "Full tunnel for internet traffic. RU_BYPASS=1 enables direct RU routing."
        return 0
    fi
    local route_file="${TMPD}/ru-routes.json"
    if wait "${RU_PID}" && ! cmp -s "${route_file}" "${RU_ROUTES}" && \
        "${NODE_BIN}" routes-date "${route_file}" >/dev/null 2>&1; then
        install -m 600 "${route_file}" "${RU_ROUTES}.new"
        mv -f "${RU_ROUTES}.new" "${RU_ROUTES}"
    fi
    RU_PID=""
    cat "${TMPD}/ru-routes.log"
    load_ru_routes
    if (( RU_READY )); then
        ok "Direct RU routing available in client profiles (RIPEstat, ${RU_DATE}). Destinations see the client's own IP."
    else
        warn "No verified RU list is available. Using the full tunnel instead."
    fi
}

routing_json() {
    jq -nc --arg enabled "${RU_BYPASS:-0}" --arg date "${RU_DATE}" \
        '{requested: ($enabled=="1"), ru_direct: ($date!=""), date: (if $date!="" then $date else null end)}'
}

# Produce a complete TrustTunnel CLI profile with certificate verification.
# tt:// links themselves do not express split routing.
tt_profile() {
    local name="$1" user pass i ipv6=false
    if [[ "${name}" == main ]]; then
        user="${T_USER}"; pass="${T_PASS}"
    else
        i="$(client_index "${name}")"; user="${name}"; pass="${CL_TPASS[i]}"
    fi
    if [[ "${TT_IPV6:-${T_IPV6:-false}}" == true ]]; then ipv6=true; fi
    printf 'loglevel = "warn"\nvpn_mode = "general"\nkillswitch_enabled = false\n'
    if [[ "$2" == 1 ]]; then
        # TrustTunnel 1.3.0 can reuse a domain exclusion for unrelated sites
        # on the same CDN address. Keep its exceptions strictly IP-based.
        printf 'exclusions_preresolve_enabled = false\nexclusions = '
        jq -c '.direct' "${RU_ROUTES}"
    fi
    printf '\n[endpoint]\nhostname = "%s"\naddresses = ["%s:%s"]\nhas_ipv6 = %s\n' "${T_SNI}" "${HOST}" "${TT_PORT}" "${ipv6}"
    printf 'username = "%s"\npassword = "%s"\n' "${user}" "${pass}"
    printf 'upstream_protocol = "http2"\nskip_verification = false\ndns_upstreams = ["tls://1.1.1.1"]\n'
    printf "certificate = '''\n%s\n'''\n\n[listener.tun]\n" "$(cat "${TT_DIR}/cert.pem")"
    # The CLI treats omitted routes as unmanaged even after a successful login.
    printf '%s\n' 'included_routes = ["0.0.0.0/0", "2000::/3"]' \
        'excluded_routes = ["0.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"]' \
        'change_system_dns = true'
}

# Stream large profiles through files, never through an exec argument.
profile_file() {
    local dest="$1"
    shift
    install -m 600 /dev/null "${dest}.new"
    if ! "$@" > "${dest}.new" || [[ ! -s "${dest}.new" ]]; then
        rm -f "${dest}.new"
        die "Could not generate ${dest}."
    fi
    if cmp -s "${dest}.new" "${dest}"; then rm -f "${dest}.new"
    else mv -f "${dest}.new" "${dest}"; fi
}

write_tunnel_profiles() {
    local base="$1" name="$2" tt="$3"
    if (( AWG_ACTIVE )); then
        profile_file "${base}.awg.conf" "${NODE_BIN}" profile "${AWG_STATE}" "${name}" "${HOST}"
        if (( RU_READY )); then
            profile_file "${base}.awg.ru.conf" "${NODE_BIN}" profile "${AWG_STATE}" "${name}" "${HOST}" "${RU_ROUTES}"
        fi
    else
        rm -f "${base}.awg.conf" "${base}.awg.ru.conf"
    fi
    if [[ -n "${tt}" && -s "${TT_DIR}/cert.pem" && -n "${T_PASS:-}" ]]; then
        profile_file "${base}.tt.toml" tt_profile "${name}" 0
        if (( RU_READY )); then profile_file "${base}.tt.ru.toml" tt_profile "${name}" 1; fi
    else
        rm -f "${base}.tt.toml" "${base}.tt.ru.toml"
    fi
    if (( RU_READY == 0 )); then rm -f "${base}.awg.ru.conf" "${base}.tt.ru.toml"; fi
}

remove_bundles() {
    rm -f "$1.sub" "$1.singbox.json" "$1.singbox.full.json" "$1.awg.conf" "$1.awg.ru.conf" "$1.tt.toml" "$1.tt.ru.toml"
}

# The compact AmneziaWG config can be scanned. For AmneziaVPN on platforms
# with a route-count limit also offer its separate IP list import (IPv4).
amnezia_exclusions() {
    jq -c '[.direct[] | select(contains(":") | not) | {hostname: ., ip:"", ips:[]}]' "${RU_ROUTES}"
}

# Base profile -> a complete client routing policy. Shared by files and the API.
singbox_routes() {
    jq --slurpfile policy "${RU_ROUTES}" '
        .route.rules += [{domain_suffix: $policy[0].domains, outbound: "direct"},
                          {ip_cidr: $policy[0].direct, outbound: "direct"}]'
}
