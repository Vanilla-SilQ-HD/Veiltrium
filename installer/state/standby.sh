# ---- Standby state receipts: offline, authenticated snapshots, not live probes ----
# A receipt contains no credentials. The shared probe key authenticates the snapshot
# and keys its fingerprint, so the fingerprint is not a password-guessing oracle.
# Local addresses, panel accounts, stats ports, counters and labels intentionally differ.
STANDBY_RECEIPT_RE='^vt-standby-1\|([0-9.]{7,15})\|([0-9]{9,11})\|([0-9a-f]{64})\|([0-9a-f]{64})$'
STANDBY_MAX_AGE=86400

standby_fingerprint() {
    local doc i hc="" tc=""
    [[ "${PROBE_KEY:-}" =~ ^[0-9a-f]{64}$ ]] || return 1
    if [[ -s "${HY2_CERT}" ]]; then hc="$(cert_sha256 "${HY2_CERT}")"; fi
    if [[ -s "${TT_DIR}/cert.pem" ]]; then tc="$(cert_sha256 "${TT_DIR}/cert.pem")"; fi
    doc="$({
        printf '%s\n' vt-state-1 hysteria "${H_AUTH}" "${H_PASSWORD}" "${H_SNI}" "${HY2_PORT}" "${H_MASQ}" "${hc}"
        printf '%s\n' reality "${R_SITE}" "${REALITY_PORT}" "${R_PRIV}" "${R_PUB}" "${R_UUID}" "${R_SID}"
        printf '%s\n' trusttunnel "${T_USER}" "${T_PASS}" "${T_SNI}" "${TT_PORT}" "${tc}"
        if [[ -s "${AWG_STATE}" ]]; then
            printf '%s\n' amneziawg
            # The physical interface names and measured MTU belong to this VPS.
            jq -cS 'del(.network.uplink,.network.uplink6,.network.mtu,.network.fixed_mtu)' "${AWG_STATE}" | sha256sum
        fi
        for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
            printf '%s\n' client "${CL_NAMES[i]}" "${CL_UUID[i]}" "${CL_HPASS[i]}" "${CL_TPASS[i]}" \
                "${CL_LIMIT[i]:-}" "${CL_EXPIRES[i]:-}" "${CL_RESET[i]:-none}" "${CL_STATE[i]:-active}" "${CL_REASON[i]:-}"
        done
    })"
    hmac_sha256_hex "${PROBE_KEY}" "${doc}"
}

standby_receipt() {
    local fp line
    is_public_ipv4 "${PUBLIC_IP:-}" || return 1
    fp="$(standby_fingerprint)" || return 1
    line="vt-standby-1|${PUBLIC_IP}|$(date +%s)|${fp}"
    printf '%s|%s\n' "${line}" "$(hmac_sha256_hex "${PROBE_KEY}" "${line}")"
}

# Validates the full token before deriving a path or using a value. Sets SR_*.
standby_receipt_valid() {
    local token="$1" now="${2:-$(date +%s)}" line mac
    [[ "${token}" =~ ${STANDBY_RECEIPT_RE} ]] || return 1
    SR_IP="${BASH_REMATCH[1]}"; SR_TS="${BASH_REMATCH[2]}"; SR_FP="${BASH_REMATCH[3]}"; mac="${BASH_REMATCH[4]}"
    [[ "${PROBE_KEY:-}" =~ ^[0-9a-f]{64}$ ]] || return 1
    is_public_ipv4 "${SR_IP}" || return 1
    (( 10#${SR_TS} <= now + 300 && now - 10#${SR_TS} <= STANDBY_MAX_AGE )) || return 1
    line="${token%|*}"
    [[ "$(hmac_sha256_hex "${PROBE_KEY}" "${line}")" == "${mac}" ]]
}

standby_status_json() {
    local fp="" receipt="" ip token status ts rows="" now
    now="$(date +%s)"
    fp="$(standby_fingerprint)" || fp=""
    receipt="$(standby_receipt)" || receipt=""
    for ip in "${STANDBY[@]+"${STANDBY[@]}"}"; do
        status=unverified; ts=""; token=""
        if [[ -s "${STATE_DIR}/standby/${ip}.receipt" ]]; then
            token="$(head -c 512 "${STATE_DIR}/standby/${ip}.receipt")"
            if [[ "${token}" =~ ${STANDBY_RECEIPT_RE} ]]; then
                # A previously stored receipt is reauthenticated, including after key rotation.
                if standby_receipt_valid "${token}" "${BASH_REMATCH[2]}"; then
                    ts="${SR_TS}"
                    if [[ -z "${fp}" || "${SR_FP}" != "${fp}" ]]; then status=changed
                    elif (( now - 10#${ts} > STANDBY_MAX_AGE || 10#${ts} > now + 300 )); then status=stale
                    else status=matching; fi
                fi
            fi
        fi
        rows+="$(jq -nc --arg ip "${ip}" --arg state "${status}" --arg ts "${ts}" \
            '{server:$ip,state:$state,checked_at:(if $ts == "" then null else ($ts|tonumber|todateiso8601) end)}')"$'\n'
    done
    printf '%s' "${rows}" | jq -s --arg receipt "${receipt}" --arg fp "${fp}" --argjson age "${STANDBY_MAX_AGE}" \
        '{schema:"veiltrium-standby/1",fingerprint:(if $fp == "" then null else $fp end),
          local_receipt:(if $receipt == "" then null else $receipt end),max_age_seconds:$age,servers:.}'
}

standby_verify() {
    local token="$1" old="" ip="" receipt_configured=0
    standby_receipt_valid "${token}" || die "invalid, foreign or expired standby receipt (valid for 24 hours; check the clocks and shared probe key)."
    for ip in "${STANDBY[@]+"${STANDBY[@]}"}"; do [[ "${ip}" != "${SR_IP}" ]] || receipt_configured=1; done
    (( receipt_configured == 1 )) || die "the receipt's address is not in STANDBY_HOSTS."
    ip="${SR_IP}"
    if [[ -s "${STATE_DIR}/standby/${ip}.receipt" ]]; then
        old="$(head -c 512 "${STATE_DIR}/standby/${ip}.receipt")"
        if [[ "${old}" =~ ${STANDBY_RECEIPT_RE} ]] && (( 10#${BASH_REMATCH[2]} > 10#${SR_TS} )); then
            die "a newer receipt is already stored; refusing to replace it."
        fi
    fi
    install -d -m 700 "${STATE_DIR}/standby"
    write_if_changed "${STATE_DIR}/standby/${ip}.receipt" "${token}"
    if [[ -n "${JSON_OUT}" ]]; then standby_status_json | json_emit
    else standby_status_json | jq -r '.servers[] | "\(.server): \(.state) (snapshot \(.checked_at))"'; fi
}
