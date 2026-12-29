# ---- Client limits: traffic quota, expiry, periodic reset, disable / enable -----------
# Only added clients have them (never "main"). State of a client lives in its env file
# (C_LIMIT, C_EXPIRES, C_RESET, C_STATE, C_REASON); the usage of the current period in
# TRAFFIC_FILE (period_start, period_bytes per client, kept by traffic_collect). A disabled
# client is left out of all active service configs; --enforce (also run by the traffic timer
# when something changes) moves clients between active and disabled in ONE clients_change.
# Weeks start on Monday, months on the 1st, days at 00:00, all UTC; an expiry date is valid
# through the end of that day.

# SIZE: plain bytes or a K/M/G/T suffix (decimal: 1G = 10^9). Prints the bytes; fails if invalid
# (not a positive integer, or more than CLIENT_LIMIT_MAX = 10^15): nothing is printed, and it
# still returns 0 (it runs inside $( ), where a failing status would fire the ERR trap).
parse_size() {
    local n mult=1
    [[ "$1" =~ ^([1-9][0-9]{0,15})([KkMmGgTt]?)$ ]] || return 0
    n="${BASH_REMATCH[1]}"
    case "${BASH_REMATCH[2]}" in
        K|k) mult=1000 ;; M|m) mult=1000000 ;; G|g) mult=1000000000 ;; T|t) mult=1000000000000 ;;
    esac
    (( 10#${n} <= CLIENT_LIMIT_MAX / mult )) || return 0
    printf '%s' "$(( 10#${n} * mult ))"
}

# 50000000000 -> "50 GB" (decimal units, as the limit is given)
size_dec() {
    awk -v b="${1:-0}" 'BEGIN { split("B KB MB GB TB PB", u, " "); i = 1
        while (b >= 1000 && i < 6) { b /= 1000; i++ }
        if (b == int(b)) printf "%d %s", b, u[i]; else printf "%.1f %s", b, u[i] }'
}

# First day of the period that contains day $2 (YYYY-MM-DD) for the reset mode $1; nothing for none.
period_start_of() {
    local dow
    case "$1" in
        daily) printf '%s' "$2" ;;
        weekly) dow="$(date -u -d "$2" +%u)"; date -u -d "$2 -$(( dow - 1 )) days" +%F ;;
        monthly) printf '%s-01' "${2:0:7}" ;;
    esac
    return 0
}

# {name: period start or ""} of the added clients that have a limit or a reset (for the traffic
# merge). Reads the client files itself: the caller may not have loaded them.
client_periods_json() {   # $1 = today
    local out
    out="$( (
        load_clients
        for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
            if [[ -n "${CL_LIMIT[i]}" || "${CL_RESET[i]}" != "none" ]]; then
                printf '%s\t%s\n' "${CL_NAMES[i]}" "$(period_start_of "${CL_RESET[i]}" "$1")"
            fi
        done
    ) 2>/dev/null | jq -R -s -c 'split("\n") | map(select(length > 0) | split("\t"))
        | map({key: .[0], value: (.[1] // "")}) | from_entries' 2>/dev/null || true)"
    if [[ "${out}" == "{"* ]]; then printf '%s' "${out}"; else printf '{}'; fi
    return 0
}

# The usage of the current period, by client name (from TRAFFIC_FILE). "-" = no period recorded.
declare -A PU_START=() PU_BYTES=()
PU_OK=0   # 1: the counters were read (a missing or unreadable file proves nothing: no quota is lifted by it)
traffic_load_period_usage() {
    local name st b
    PU_START=(); PU_BYTES=(); PU_OK=0
    [[ -s "${TRAFFIC_FILE}" ]] && command -v jq >/dev/null 2>&1 || return 0
    jq -e 'type == "object"' "${TRAFFIC_FILE}" >/dev/null 2>&1 || return 0
    PU_OK=1
    while IFS=$'\t' read -r name st b; do
        PU_START["${name}"]="${st}"; PU_BYTES["${name}"]="${b}"
    done < <(jq -r '(.clients // {}) | to_entries[]
        | [.key, (.value.period_start // "-"), (.value.period_bytes | if type == "number" and . > 0 then floor else 0 end | tostring)] | @tsv' \
        "${TRAFFIC_FILE}" 2>/dev/null || true)
    return 0
}

# Bytes counted against the limit of client $1 (reset mode $2) on day $3: the recorded usage,
# or 0 when the record is of an earlier period (the collector has not rolled it over yet).
# Sets PB_NOW.
client_period_bytes() {
    local s="${PU_START[$1]:--}" b="${PU_BYTES[$1]:-0}" want
    PB_NOW=0
    [[ "${b}" =~ ^[0-9]{1,16}$ ]] || return 0
    if [[ -n "$2" && "$2" != "none" ]]; then
        want="$(period_start_of "$2" "$3")"
        [[ "${s}" == "${want}" ]] || return 0
    fi
    PB_NOW="${b}"
    return 0
}

# What a client should be, given: state, reason, limit, expires, bytes of the period, today.
# Prints "active" or "disabled <manual|quota|expired>". A manual disable stays until it is
# lifted by hand; a quota or expiry disable lasts only while the condition holds.
client_decision() {
    local st="$1" rs="$2" lim="$3" ex="$4" pb="$5" today="$6" viol=""
    if [[ "${st}" == "disabled" && ( "${rs}" == "manual" || -z "${rs}" ) ]]; then
        printf 'disabled manual'; return 0
    fi
    if [[ -n "${ex}" ]] && (( 10#${today//-/} > 10#${ex//-/} )); then viol="expired"
    elif [[ -n "${lim}" ]] && (( 10#${pb:-0} >= 10#${lim} )); then viol="quota"; fi
    if [[ -n "${viol}" ]]; then printf 'disabled %s' "${viol}"; else printf 'active'; fi
    return 0
}

# The changes to make: parallel arrays; PLAN_LIMIT / PLAN_EXPIRES / PLAN_RESET hold the new
# settings ("-" = keep); PLAN_TEXT is the message for a change of state ("" = settings only).
PLAN_NAMES=(); PLAN_STATE=(); PLAN_REASON=(); PLAN_LIMIT=(); PLAN_EXPIRES=(); PLAN_RESET=(); PLAN_TEXT=()
plan_reset() {
    PLAN_NAMES=(); PLAN_STATE=(); PLAN_REASON=(); PLAN_LIMIT=(); PLAN_EXPIRES=(); PLAN_RESET=(); PLAN_TEXT=()
    return 0
}
plan_add() {   # name, state, reason, limit, expires, reset, text
    PLAN_NAMES+=("$1"); PLAN_STATE+=("$2"); PLAN_REASON+=("$3"); PLAN_LIMIT+=("$4")
    PLAN_EXPIRES+=("$5"); PLAN_RESET+=("$6"); PLAN_TEXT+=("$7")
    return 0
}

# The message of a change of client $1 to state $2 (reason $3); limit $4 and expiry $5 in force.
client_change_text() {
    if [[ "$2" == "active" ]]; then printf 'client %s re-enabled' "$1"; return 0; fi
    case "$3" in
        quota) printf 'client %s disabled: quota %s reached' "$1" "$(size_dec "$4")" ;;
        expired) printf 'client %s disabled: expired on %s' "$1" "$5" ;;
        *) printf 'client %s disabled manually' "$1" ;;
    esac
    return 0
}

# Fills PLAN_* with the clients whose state or reason must change now (CL_* loaded, counters
# current). $1 = today (YYYY-MM-DD, default: today UTC).
enforce_plan() {
    local today="${1:-$(date -u +%F)}" i dec want rs
    plan_reset
    traffic_load_period_usage
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        client_period_bytes "${CL_NAMES[i]}" "${CL_RESET[i]}" "${today}"
        dec="$(client_decision "${CL_STATE[i]}" "${CL_REASON[i]}" "${CL_LIMIT[i]}" "${CL_EXPIRES[i]}" "${PB_NOW}" "${today}")"
        want="${dec%% *}"; rs=""
        if [[ "${dec}" == *" "* ]]; then rs="${dec#* }"; fi
        if [[ "${want}" == "${CL_STATE[i]}" && "${rs}" == "${CL_REASON[i]}" ]]; then continue; fi
        # no readable counters: a client stopped for its quota stays stopped
        if (( PU_OK == 0 )) && [[ "${want}" == "active" && "${CL_REASON[i]}" == "quota" ]]; then continue; fi
        if [[ "${want}" == "${CL_STATE[i]}" ]]; then
            plan_add "${CL_NAMES[i]}" "${want}" "${rs}" - - - ""
        else
            plan_add "${CL_NAMES[i]}" "${want}" "${rs}" - - - \
                "$(client_change_text "${CL_NAMES[i]}" "${want}" "${rs}" "${CL_LIMIT[i]}" "${CL_EXPIRES[i]}")"
        fi
    done
    return 0
}

# The traffic timer asks: does any client need a state change? (own subshell: a damaged
# client file only means "no")
enforce_needed() {
    ( load_clients; enforce_plan; (( ${#PLAN_NAMES[@]} > 0 )) ) 2>/dev/null
}

# After a failed (rolled back) run from the timer, it does not try again for an hour: every
# attempt restarts the proxies.
enforce_backoff_ok() {
    [[ ! -f "${ENFORCE_FAILED}" ]] || (( $(date +%s) - $(stat -c %Y "${ENFORCE_FAILED}" 2>/dev/null || echo 0) > 3600 ))
}

# The header line of a disabled client's details file.
client_disabled_line() {   # name, reason
    printf 'DISABLED (%s): the server does not accept this client until it is enabled again (bash veiltrium.sh --enable-client %s).' "$2" "$1"
}
# Puts the header on (or takes it off) the details file of client $1, without rewriting the rest.
client_file_mark() {
    local f="${CLIENT_FILES_DIR}/$1.txt" i
    i="$(client_index "$1")"
    [[ -f "${f}" && -n "${i}" ]] || return 0
    install -m 600 /dev/null "${f}.new"
    {
        if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then client_disabled_line "$1" "${CL_REASON[i]}"; printf '\n'; fi
        sed '1{/^DISABLED (/d}' "${f}"
    } > "${f}.new"
    mv -f "${f}.new" "${f}"
    return 0
}

# Applies PLAN_*: the files of the changed clients are staged in ${TMPD}/apply; a change of
# state goes through clients_change apply (configs, restart, real-client checks, rollback);
# settings or reasons alone only rewrite the files (nothing restarts). Then, for every change of
# state: the message, an alert and, with $1 = audit, an audit line of its own.
clients_apply_plan() {
    local k i f cfg=0
    (( ${#PLAN_NAMES[@]} )) || return 0
    install -d -m 700 "${TMPD}/apply"
    rm -f "${TMPD}/apply"/*.env
    for (( k = 0; k < ${#PLAN_NAMES[@]}; k++ )); do
        i="$(client_index "${PLAN_NAMES[k]}")"
        [[ -n "${i}" ]] || die "no client ${PLAN_NAMES[k]}."
        write_client_env_i "${i}" "${PLAN_STATE[k]}" "${PLAN_REASON[k]}" "${PLAN_LIMIT[k]}" "${PLAN_EXPIRES[k]}" \
            "${PLAN_RESET[k]}" "${TMPD}/apply/${PLAN_NAMES[k]}.env"
        if [[ "${PLAN_STATE[k]}" != "${CL_STATE[i]}" ]]; then cfg=1; fi
    done
    if (( cfg == 1 )); then
        clients_change apply ""
    else
        for f in "${TMPD}/apply"/*.env; do mv -f "${f}" "${CLIENTS_DIR}/${f##*/}"; done
        load_clients
        for (( k = 0; k < ${#PLAN_NAMES[@]}; k++ )); do client_file_mark "${PLAN_NAMES[k]}"; done
    fi
    for (( k = 0; k < ${#PLAN_NAMES[@]}; k++ )); do
        [[ -n "${PLAN_TEXT[k]}" ]] || continue
        info "${PLAN_TEXT[k]}"
        alert_notify client "${PLAN_TEXT[k]}"
        if [[ "${1:-}" == "audit" ]]; then
            if [[ "${PLAN_STATE[k]}" == "active" ]]; then audit_append client-enabled "${PLAN_NAMES[k]}" ok
            else audit_append client-disabled "${PLAN_NAMES[k]}" ok; fi
        fi
    done
    return 0
}

# Forgets the period usage of client $1 (it starts again from zero when a limit or reset is set).
traffic_period_clear() {
    traffic_edit 'if .clients[$n] then .clients[$n] |= del(.period_start, .period_bytes) else . end' --arg n "$1"
}

# --set-client / --disable-client / --enable-client / --enforce (node_context done, clients loaded).
# $1 = mode, $2 = client name; SET_LIMIT / SET_EXPIRES / SET_RESET: what --set-client was given
# ("" = not given, "none", bytes / a date / a reset mode). Sets RESULT_EXTRA (JSON for --json).
client_limits_main() {
    local mode="$1" name="$2" i today lim ex rst old_had new_had dec want rs pb
    today="$(date -u +%F)"
    RESULT_EXTRA='{}'
    plan_reset
    traffic_collect
    if [[ "${mode}" == "enforce" ]]; then
        enforce_plan "${today}"
        if (( ${#PLAN_NAMES[@]} == 0 )); then info "No client needs a change."; return 0; fi
        if [[ -n "${VEILTRIUM_TIMER:-}" ]]; then install -d -m 700 "${STATE_DIR}"; : > "${ENFORCE_FAILED}"; fi
        clients_apply_plan audit
        rm -f "${ENFORCE_FAILED}"
        RESULT_EXTRA="$(jq -nc '$ARGS.positional' --args "${PLAN_NAMES[@]}" | jq -c '{changed: .}')"
        return 0
    fi
    i="$(client_index "${name}")"
    [[ -n "${i}" ]] || die "no client ${name} (see --list-clients)."
    lim="${CL_LIMIT[i]}"; ex="${CL_EXPIRES[i]}"; rst="${CL_RESET[i]}"
    case "${mode}" in
        set-client)
            case "${SET_LIMIT}" in "") ;; none) lim="" ;; *) lim="${SET_LIMIT}" ;; esac
            case "${SET_EXPIRES}" in "") ;; none) ex="" ;; *) ex="${SET_EXPIRES}" ;; esac
            if [[ -n "${SET_RESET}" ]]; then rst="${SET_RESET}"; fi
            old_had=0; new_had=0
            if [[ -n "${CL_LIMIT[i]}" || "${CL_RESET[i]}" != "none" ]]; then old_had=1; fi
            if [[ -n "${lim}" || "${rst}" != "none" ]]; then new_had=1; fi
            # counting starts when a limit or reset first appears, and stops when both are gone
            if (( old_had != new_had || new_had == 0 )); then traffic_period_clear "${name}"; fi
            traffic_load_period_usage
            client_period_bytes "${name}" "${rst}" "${today}"
            dec="$(client_decision "${CL_STATE[i]}" "${CL_REASON[i]}" "${lim}" "${ex}" "${PB_NOW}" "${today}")"
            want="${dec%% *}"; rs=""
            if [[ "${dec}" == *" "* ]]; then rs="${dec#* }"; fi
            if [[ "${want}" == "${CL_STATE[i]}" ]]; then
                plan_add "${name}" "${want}" "${rs}" "${lim}" "${ex}" "${rst}" ""
            else
                plan_add "${name}" "${want}" "${rs}" "${lim}" "${ex}" "${rst}" "$(client_change_text "${name}" "${want}" "${rs}" "${lim}" "${ex}")"
            fi
            clients_apply_plan audit
            ok "Client ${name}: limit $([[ -n "${lim}" ]] && size_dec "${lim}" || echo none), expires ${ex:-never}, reset ${rst}."
            ;;
        disable-client)
            if [[ "${CL_STATE[i]:-}" == "disabled" && "${CL_REASON[i]}" == "manual" ]]; then
                info "Client ${name} is already disabled."; return 0
            fi
            plan_add "${name}" disabled manual - - - "$(client_change_text "${name}" disabled manual 0 "")"
            clients_apply_plan
            ok "Client ${name} disabled: its credentials no longer work (--enable-client ${name} brings it back)."
            ;;
        enable-client)
            if [[ "${CL_STATE[i]}" != "disabled" ]]; then info "Client ${name} is already active."; return 0; fi
            traffic_load_period_usage
            client_period_bytes "${name}" "${rst}" "${today}"
            pb="${PB_NOW}"
            dec="$(client_decision active "" "${lim}" "${ex}" "${pb}" "${today}")"
            case "${dec}" in
                "disabled quota") die "client ${name} has used its quota ($(size_dec "${pb}") of $(size_dec "${lim}")); raise it first: bash $0 --set-client ${name} --limit SIZE" ;;
                "disabled expired") die "client ${name} expired on ${ex}; set a new date first: bash $0 --set-client ${name} --expires YYYY-MM-DD" ;;
            esac
            plan_add "${name}" active "" - - - "$(client_change_text "${name}" active "" 0 "")"
            clients_apply_plan
            ok "Client ${name} enabled: its credentials work again."
            ;;
    esac
    return 0
}
