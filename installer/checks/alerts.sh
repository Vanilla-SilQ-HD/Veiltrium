# ---- Alerts (outbound only, opt-in) -------------------------------------------
# Telegram bot (ALERT_TG_TOKEN + ALERT_TG_CHAT) and/or a webhook (ALERT_WEBHOOK, https; POST JSON).
# Saved in ${ALERTS_ENV} (600). "none" clears. The token is never printed or logged, and goes to
# curl through its config on stdin, so it is not on a command line.
ALERTS_ENV="${SCANNER_DIR}/alerts.env"
ALERT_STATE="${STATE_DIR}/alert-state"
A_TOKEN=""; A_CHAT=""; A_HOOK=""; A_ENABLED=0; A_DIRTY=0
A_RES_TG="off"; A_RES_HOOK="off"
ALERT_TOKEN_RE='^[0-9]{5,12}:[A-Za-z0-9_-]{30,64}$'
ALERT_CHAT_RE='^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$'
ALERT_HOOK_RE='^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%&=+:@/-]*)?(\?[A-Za-z0-9._~%&=+:@/?-]*)?$'

alert_valid_token() { [[ "$1" =~ ${ALERT_TOKEN_RE} ]]; }
alert_valid_chat() { [[ "$1" =~ ${ALERT_CHAT_RE} ]]; }
alert_valid_hook() { (( ${#1} <= 512 )) && [[ "$1" =~ ${ALERT_HOOK_RE} ]]; }
alert_mask_token() { printf '%s:****' "${1%%:*}"; }
alert_hook_host() { local h="${1#https://}"; h="${h%%[/?]*}"; printf '%s' "${h}"; }

# Reads the saved settings (only values that pass the validation).
alert_load_saved() {
    local k v
    A_TOKEN=""; A_CHAT=""; A_HOOK=""
    [[ -f "${ALERTS_ENV}" ]] || return 0
    while IFS='=' read -r k v || [[ -n "${k}" ]]; do
        case "${k}" in
            ALERT_TG_TOKEN) if alert_valid_token "${v}"; then A_TOKEN="${v}"; fi ;;
            ALERT_TG_CHAT) if alert_valid_chat "${v}"; then A_CHAT="${v}"; fi ;;
            ALERT_WEBHOOK) if alert_valid_hook "${v}"; then A_HOOK="${v}"; fi ;;
        esac
    done < "${ALERTS_ENV}"
    return 0
}

# Settings: the variables given now, else the saved ones. Sets A_TOKEN, A_CHAT, A_HOOK,
# A_ENABLED, A_DIRTY (1: something was given and must be saved). Dies on an invalid value.
alert_prepare() {
    local t="${ALERT_TG_TOKEN:-}" c="${ALERT_TG_CHAT:-}" w="${ALERT_WEBHOOK:-}"
    alert_load_saved
    A_DIRTY=0
    if [[ "${t}" == "none" || "${c}" == "none" ]]; then
        A_TOKEN=""; A_CHAT=""; A_DIRTY=1
    else
        if [[ -n "${t}" ]]; then
            alert_valid_token "${t}" || die "ALERT_TG_TOKEN is not a Telegram bot token (like 123456789:AAH..., from @BotFather)."
            A_TOKEN="${t}"; A_DIRTY=1
        fi
        if [[ -n "${c}" ]]; then
            alert_valid_chat "${c}" || die "ALERT_TG_CHAT must be a numeric chat id (like 123456789 or -100123456789) or @channelname."
            A_CHAT="${c}"; A_DIRTY=1
        fi
    fi
    if [[ "${w}" == "none" ]]; then A_HOOK=""; A_DIRTY=1
    elif [[ -n "${w}" ]]; then
        alert_valid_hook "${w}" || die "ALERT_WEBHOOK must be an https:// URL without spaces or quotes (up to 512 characters)."
        A_HOOK="${w}"; A_DIRTY=1
    fi
    if { [[ -n "${A_TOKEN}" && -z "${A_CHAT}" ]] || [[ -z "${A_TOKEN}" && -n "${A_CHAT}" ]]; }; then
        if (( A_DIRTY == 1 )); then die "Telegram alerts need both ALERT_TG_TOKEN and ALERT_TG_CHAT."; fi
        A_TOKEN=""; A_CHAT=""
    fi
    A_ENABLED=0
    if [[ -n "${A_TOKEN}" || -n "${A_HOOK}" ]]; then A_ENABLED=1; fi
    return 0
}

# Writes the settings given in this run (nothing given: no change). No channel left: the file and the state go.
alert_save() {
    (( A_DIRTY == 1 )) || return 0
    if (( A_ENABLED == 0 )); then
        rm -f "${ALERTS_ENV}" "${ALERT_STATE}" "${ALERT_STATE}.standby"
        return 0
    fi
    install -d -m 700 "${SCANNER_DIR}"
    install -m 600 /dev/null "${ALERTS_ENV}.new"
    {
        printf '# veiltrium: alert channels (secret: root only)\n'
        if [[ -n "${A_TOKEN}" ]]; then printf 'ALERT_TG_TOKEN=%s\nALERT_TG_CHAT=%s\n' "${A_TOKEN}" "${A_CHAT}"; fi
        if [[ -n "${A_HOOK}" ]]; then printf 'ALERT_WEBHOOK=%s\n' "${A_HOOK}"; fi
    } > "${ALERTS_ENV}.new"
    mv -f "${ALERTS_ENV}.new" "${ALERTS_ENV}"
    return 0
}

alert_describe() {   # one line, no secrets
    local s=()
    if [[ -n "${A_TOKEN}" ]]; then s+=("Telegram (bot $(alert_mask_token "${A_TOKEN}"), chat ${A_CHAT})"); fi
    if [[ -n "${A_HOOK}" ]]; then s+=("webhook ($(alert_hook_host "${A_HOOK}"))"); fi
    (IFS=';'; printf '%s' "${s[*]}")
}

# Sends $1 (text) for the event $2 to every channel. Sets A_RES_TG and A_RES_HOOK
# (off | ok | failed: ...). Never fails; failures go to the journal.
alert_send() {
    local text="$1" event="${2:-info}" code rc json why
    A_RES_TG="off"; A_RES_HOOK="off"
    if [[ -n "${A_TOKEN}" ]]; then
        rc=0
        code="$(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "${A_TOKEN}" \
            | curl -K - --proto '=https' --tlsv1.2 --max-time 10 -sS -o /dev/null -w '%{http_code}' \
                --data-urlencode "chat_id=${A_CHAT}" --data-urlencode "text=${text}" 2>/dev/null)" || rc=$?
        if (( rc == 0 )) && [[ "${code}" == "200" ]]; then A_RES_TG="ok"
        else
            if (( rc != 0 )); then why="curl exit ${rc}"; else why="HTTP ${code}"; fi
            A_RES_TG="failed: ${why}"
        fi
    fi
    if [[ -n "${A_HOOK}" ]]; then
        rc=0
        if ! command -v jq >/dev/null 2>&1; then A_RES_HOOK="failed: jq is missing"
        else
            json="$(jq -nc --arg node "${LABEL}" --arg server "${PUBLIC_IP:-unknown}" --arg event "${event}" \
                --arg text "${text}" --arg time "$(date -u +%FT%TZ)" \
                '{node: $node, server: $server, event: $event, text: $text, time: $time}')"
            code="$(printf 'url = "%s"\n' "${A_HOOK}" \
                | curl -K - --proto '=https' --tlsv1.2 --max-time 10 -sS -o /dev/null -w '%{http_code}' \
                    -H 'Content-Type: application/json' --data-binary "${json}" 2>/dev/null)" || rc=$?
            if (( rc == 0 )) && [[ "${code}" == 2* ]]; then A_RES_HOOK="ok"
            else
                if (( rc != 0 )); then why="curl exit ${rc}"; else why="HTTP ${code}"; fi
                A_RES_HOOK="failed: ${why}"
            fi
        fi
    fi
    if [[ "${A_RES_TG}" == failed* || "${A_RES_HOOK}" == failed* ]]; then
        logger -t veiltrium-alert "alert '${event}' not delivered: telegram ${A_RES_TG}; webhook ${A_RES_HOOK}" 2>/dev/null || true
    fi
    return 0
}

# An event for the owner: the text starts with the node name and address. A no-op without channels.
alert_notify() {   # event, text
    (( A_ENABLED == 1 )) || return 0
    alert_send "${LABEL} (${PUBLIC_IP:-unknown}): $2" "$1"
    return 0
}

# State between runs (${ALERT_STATE}: key=value lines) so that each change alerts once.
astate_get() {   # key -> value, 0 if unset
    local v=""
    if [[ -f "${ALERT_STATE}" ]]; then v="$(sed -n "s/^$1=//p" "${ALERT_STATE}" | tail -n 1 || true)"; fi
    printf '%s' "${v:-0}"
}
astate_set() {   # key value
    local tmp="${ALERT_STATE}.new"
    install -d -m 700 "$(dirname "${ALERT_STATE}")"
    install -m 600 /dev/null "${tmp}"
    { if [[ -f "${ALERT_STATE}" ]]; then grep -v "^$1=" "${ALERT_STATE}" || true; fi; printf '%s=%s\n' "$1" "$2"; } > "${tmp}"
    mv -f "${tmp}" "${ALERT_STATE}"
    return 0
}

svc_is_active() { systemctl is-active --quiet "$1"; }

# One check of the given services: "down" after 2 checks in a row without "active", "recovered" once.
alert_watch_services() {
    local svc key bad
    for svc in "$@"; do
        key="${svc//-/_}"
        if svc_is_active "${svc}"; then
            if [[ "$(astate_get "svc_${key}_down")" == "1" ]]; then
                alert_notify recovered "${svc} is running again."
                astate_set "svc_${key}_down" 0
            fi
            if [[ "$(astate_get "svc_${key}_bad")" != "0" ]]; then astate_set "svc_${key}_bad" 0; fi
        else
            bad=$(( $(astate_get "svc_${key}_bad") + 1 ))
            astate_set "svc_${key}_bad" "${bad}"
            if (( bad >= 2 )) && [[ "$(astate_get "svc_${key}_down")" != "1" ]]; then
                alert_notify down "${svc} is down (not active in ${bad} checks in a row). Look at: journalctl -u ${svc} -n 50"
                astate_set "svc_${key}_down" 1
            fi
        fi
    done
    return 0
}

# Standby snapshots are evidence of saved state, not live reachability. Keep a
# separate per-channel ledger: a failed channel retries without repeating a delivered alert.
alert_watch_standby() {
    (( A_ENABLED == 1 )) || return 0
    local doc rows ip state key prev channel pending_tg pending_hook event text channels standby_keep=" channels "
    local token="${A_TOKEN}" hook="${A_HOOK}" ALERT_STATE="${ALERT_STATE}.standby"
    if ! doc="$(load_clients && set_hy2_auth_main && standby_status_json)" || ! jq -e '
        .schema == "veiltrium-standby/1" and (.servers | type == "array") and
        all(.servers[]; (.server | type == "string") and (.state | IN("matching", "changed", "stale", "unverified")))
        ' <<<"${doc}" >/dev/null; then
        logger -t veiltrium-alert 'standby snapshot check failed; alert state preserved' 2>/dev/null || true
        return 0
    fi
    rows="$(jq -r '.servers[] | [.server,.state] | @tsv' <<<"${doc}")"
    while read -r ip state; do
        [[ -n "${ip}" ]] || continue
        is_public_ipv4 "${ip}" || return 0
        key="s_${ip//./_}"
        standby_keep+="${key}_tg ${key}_hook "
    done <<<"${rows}"
    channels="$(printf '%s\n' "${token}" "${A_CHAT}" "${hook}" | sha256sum | cut -c1-64)"
    if [[ "$(astate_get channels)" != "${channels}" ]]; then
        rm -f "${ALERT_STATE}"
        astate_set channels "${channels}"
    fi
    # Forget removed addresses silently; re-adding them starts a new observation.
    if [[ -f "${ALERT_STATE}" ]]; then
        install -m 600 /dev/null "${ALERT_STATE}.new"
        awk -F= -v keep="${standby_keep}" 'index(keep, " " $1 " ") { print }' "${ALERT_STATE}" > "${ALERT_STATE}.new"
        mv -f "${ALERT_STATE}.new" "${ALERT_STATE}"
    fi
    while read -r ip state; do
        [[ -n "${ip}" ]] || continue
        key="s_${ip//./_}"; pending_tg=0; pending_hook=0
        for channel in tg hook; do
            if [[ "${channel}" == tg && -z "${token}" ]] || [[ "${channel}" == hook && -z "${hook}" ]]; then continue; fi
            prev="$(astate_get "${key}_${channel}")"
            if [[ "${prev}" == "${state}" ]]; then continue; fi
            if [[ "${state}" == matching && "${prev}" == 0 ]]; then
                astate_set "${key}_${channel}" matching
            elif [[ "${channel}" == tg ]]; then pending_tg=1
            else pending_hook=1; fi
        done
        if (( pending_tg == 0 && pending_hook == 0 )); then continue; fi
        event=standby
        case "${state}" in
            changed) text="standby ${ip}: its signed snapshot differs from this node. Update the standby copy and exchange fresh receipts (--standby-receipt / --verify-standby)." ;;
            stale) text="standby ${ip}: its matching snapshot is older than 24 hours. Exchange fresh receipts before relying on the standby." ;;
            unverified) text="standby ${ip}: no authenticated snapshot is available. Exchange receipts (--standby-receipt / --verify-standby) to verify its saved state." ;;
            matching) event=standby_recovered; text="standby ${ip}: a fresh signed snapshot matches this node again." ;;
        esac
        text+=" This is a snapshot comparison, not a live connectivity test."
        A_TOKEN=""; A_HOOK=""
        if (( pending_tg )); then A_TOKEN="${token}"; fi
        if (( pending_hook )); then A_HOOK="${hook}"; fi
        alert_notify "${event}" "${text}"
        A_TOKEN="${token}"; A_HOOK="${hook}"
        if (( pending_tg )) && [[ "${A_RES_TG}" == ok ]]; then astate_set "${key}_tg" "${state}"; fi
        if (( pending_hook )) && [[ "${A_RES_HOOK}" == ok ]]; then astate_set "${key}_hook" "${state}"; fi
    done <<<"${rows}"
    return 0
}

# The check from Russia: $1 = verdict, $2 = bad_streak, $3 = networks. Alerts when the streak reaches 2 and
# when it is reachable again after that alert.
alert_russia_eval() {
    if (( $2 >= 2 )) && [[ "$(astate_get russia_alerted)" != "1" ]]; then
        alert_notify russia "not reachable from Russia in $2 checks in a row: $1 (${3:-no networks}). Move to a new server (--export / --import) or switch the clients to a standby address."
        astate_set russia_alerted 1
    elif [[ "$1" == "reachable" && "$(astate_get russia_alerted)" == "1" ]]; then
        alert_notify recovered "reachable from Russia again."
        astate_set russia_alerted 0
    fi
    return 0
}
