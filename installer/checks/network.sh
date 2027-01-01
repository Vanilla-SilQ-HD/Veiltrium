cert_sha256() {   # hex SHA-256 of the certificate (pinSHA256 for Hysteria clients)
    local fp
    fp="$(openssl x509 -in "$1" -noout -fingerprint -sha256)"
    fp="${fp#*=}"; fp="${fp//:/}"
    printf '%s' "${fp,,}"
}
cert_pubkey_sha256() {   # base64 SHA-256 of the public key (sing-box certificate_public_key_sha256)
    openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der \
        | openssl dgst -sha256 -binary | openssl enc -base64 -A
}
cert_not_after() { openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2 || true; }

wait_listening() {   # $1 = ss filter (-Hulpn / -Htlpn), $2 = port, $3 = process name
    local _
    for _ in $(seq 1 30); do
        [[ "$(ss "$1" "sport = :$2" 2>/dev/null || true)" == *"\"$3\""* ]] && return 0
        sleep 0.5
    done
    return 1
}
wait_tcp_port() {   # $1 = port on loopback
    local _
    for _ in $(seq 1 30); do
        [[ -n "$(ss -Htln "sport = :$1" 2>/dev/null || true)" ]] && return 0
        sleep 0.3
    done
    return 1
}
free_port() {   # unused TCP/UDP port, excluding any ports passed as arguments
    local p sockets first last attempt
    read -r first last < /proc/sys/net/ipv4/ip_local_port_range || return 1
    for (( attempt=0; attempt<50; attempt++ )); do
        p=$(( 20000 + RANDOM % 30000 ))
        [[ " $* " != *" ${p} "* ]] || continue
        # Prefer ports outside the kernel's outgoing range. Some hosts cover the whole pool.
        if (( attempt < 40 && p >= first && p <= last )); then continue; fi
        # Outgoing connections and TIME_WAIT can block a bind even without a listener.
        sockets="$(ss -Htaun "sport = :${p}")" || return 1
        if [[ -z "${sockets}" ]]; then printf '%s' "${p}"; return 0; fi
    done
    printf 'Could not find a free loopback port.\n' >&2
    return 1
}
# Loopback port of a proxy's statistics endpoint: $1 = the saved one (kept if nothing else uses
# it: free, or held by the process $2), else a new free port. $3... = ports to avoid.
stats_port_pick() {
    local saved="$1" proc="$2" listener
    shift 2
    if [[ "${saved}" =~ ^[1-9][0-9]{0,4}$ && " $* " != *" ${saved} "* ]] && (( saved <= 65535 )); then
        listener="$(ss -Htanp "sport = :${saved}")" || return 1
        if [[ -z "${listener}" ]] || grep '^LISTEN ' <<<"${listener}" | grep -F "\"${proc}\"" >/dev/null; then
            printf '%s' "${saved}"; return 0
        fi
    fi
    free_port "${saved}" "$@"
}
stop_pid() {   # $1 = pid (may be empty)
    if [[ -n "${1:-}" ]]; then
        kill "$1" 2>/dev/null || true
        wait "$1" 2>/dev/null || true
    fi
    return 0
}

# Through a local SOCKS proxy ($1 = port): $2 requests, each to gstatic and, if that
# fails, to Cloudflare (one site being down must not fail the check).
# Sets TP_OK, TP_FAIL and TP_MED (median time of the successful requests, ms).
tunnel_probe() {
    local i url out code t done_one
    local -a times=()
    TP_OK=0; TP_FAIL=0; TP_MED=0
    for (( i = 0; i < $2; i++ )); do
        done_one=0
        for url in https://www.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204; do
            out="$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --max-time 12 \
                --socks5-hostname "127.0.0.1:$1" "${url}" 2>/dev/null || true)"
            code="${out%% *}"; t="${out#* }"
            if [[ "${code}" == "204" ]]; then times+=("$(ms "${t}")"); done_one=1; break; fi
        done
        if (( done_one == 1 )); then TP_OK=$((TP_OK + 1)); else TP_FAIL=$((TP_FAIL + 1)); fi
    done
    if (( ${#times[@]} )); then TP_MED="$(median "${times[@]}")"; fi
    return 0
}
