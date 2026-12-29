# ---- Home-network (MTS) probe results ---------------------------------------
# keenetic-vpn-probe.sh signs its results with HMAC-SHA256 (RFC 2104); the key is
# the 32-byte PROBE_KEY of this server's probe profile. Per server it sends one
# line per test and a run header that binds them (count and SHA-256 of all lines):
#   v2|epoch|run_id|server_ip|wan|test|sni|port|route|status|ok/attempts|median_ms|payload_bytes|error
#   v2run|epoch|run_id|server_ip|wan|count|sha256
# A run is taken whole or not at all, and only once (no replays, no dropped lines).
# Only these lines are used; the rest of the JSON is for people.
MTS_RECORD_RE='^v2\|[0-9]{9,11}\|[0-9a-f]{16}\|[0-9.]{7,15}\|[A-Za-z0-9_.-]{1,15}\|(reality|reality_trial|hysteria2|tt_h2|tt_h3)\|[A-Za-z0-9.-]{1,253}\|[0-9]{1,5}\|(verified|route_unverified)\|(ok|fail|degraded|skipped)\|[0-9]{1,3}/[0-9]{1,3}\|[0-9]{1,7}\|[0-9]{1,12}\|[a-z0-9_]{0,40}$'
MTS_HEADER_RE='^v2run\|[0-9]{9,11}\|[0-9a-f]{16}\|[0-9.]{7,15}\|[A-Za-z0-9_.-]{1,15}\|[0-9]{1,3}\|[0-9a-f]{64}$'

# HMAC-SHA256 with sha256sum only (the key never appears in a command line).
# $1 = key in hex (at most 64 bytes), $2 = message. Prints the hex digest.
hmac_sha256_hex() {
    local key="$1" ipad="" opad="" inner i b
    while (( ${#key} < 128 )); do key+="0"; done
    for (( i = 0; i < 128; i += 2 )); do
        b=$(( 16#${key:i:2} ))
        printf -v ipad '%s\\x%02x' "${ipad}" $(( b ^ 0x36 ))
        printf -v opad '%s\\x%02x' "${opad}" $(( b ^ 0x5c ))
    done
    inner="$({ printf '%b' "${ipad}"; printf '%s' "$2"; } | sha256sum | cut -c1-64)"
    { printf '%b' "${opad}"; printf '%b' "$(sed 's/../\\x&/g' <<<"${inner}")"; } | sha256sum | cut -c1-64
}

# $1 = test, $2 = SNI -> ok|fail|degraded|stalled|route_unverified|stale|untested
# The newest result counts ("skipped" is no result); on the same time the worse one wins.
# stalled = a degraded result whose error is payload_stalled_<N>kb: the tunnel connects, but
# transfers freeze after a few KB (the TSPU 16-20 KB cut-off). Older probes wrote
# payload_stalled_rc<N>; those stay plain "degraded".
mts_status() {
    local line ts route status err now
    if [[ ! -s "${MTS_RECORDS}" ]]; then printf 'untested'; return 0; fi
    line="$(awk -F'|' -v t="$1" -v s="$2" '
        $1 == "v2" && ($6 == t || (t == "reality" && $6 == "reality_trial")) && $7 == s && $10 != "skipped" {
            rank = ($10 == "ok" ? 0 : ($10 == "degraded" ? 1 : 2)) + ($9 == "verified" ? 0 : 3)
            print $2, rank, $9, $10, $14 }' "${MTS_RECORDS}" | sort -k1,1n -k2,2n | tail -n 1 || true)"
    if [[ -z "${line}" ]]; then printf 'untested'; return 0; fi
    read -r ts _ route status err <<<"${line}"
    now="$(date +%s)"
    if (( now - 10#${ts} > MTS_MAX_AGE_DAYS * 86400 )); then printf 'stale'
    elif [[ "${route}" != "verified" ]]; then printf 'route_unverified'
    elif [[ "${status}" == "degraded" && "${err:-}" =~ ^payload_stalled_[0-9]+kb$ ]]; then printf 'stalled'
    else printf '%s' "${status}"; fi
    return 0
}

# Timestamp of the newest non-skipped record used by mts_status (including stale records).
mts_checked_at() {
    local ts
    [[ -s "${MTS_RECORDS}" ]] || return 0
    ts="$(awk -F'|' -v t="$1" -v s="$2" '
        $1 == "v2" && ($6 == t || (t == "reality" && $6 == "reality_trial")) && $7 == s && $10 != "skipped" {print $2}' \
        "${MTS_RECORDS}" | sort -n | tail -n 1)"
    if [[ "${ts}" =~ ^[0-9]{9,11}$ ]]; then date -u -d "@${ts}" +%FT%TZ 2>/dev/null || true; fi
    return 0
}

# $1 = file or "-" (stdin)
mts_import() {
    local src="$1" i n hdr hmac f_ts f_run f_ip f_wan f_n f_hash rec mac now ok
    local acc=0 runs=0 manual=0 bad=0 other=0 stale=0 invalid=0 dup=0
    command -v jq >/dev/null 2>&1 || die "jq is missing: run the installer once (bash $0) first."
    load_probe_env
    [[ -n "${PROBE_KEY}" ]] || die "this server has no probe key yet: run the installer once (bash $0) first."
    if [[ "${src}" == "-" ]]; then cat > "${TMPD}/mts.json"; else cp -- "${src}" "${TMPD}/mts.json"; fi
    # tolerate a UTF-8 BOM and CRLF from Windows copies
    sed -i '1s/^\xEF\xBB\xBF//; s/\r$//' "${TMPD}/mts.json"
    jq -e '.schema == "veiltrium-probe/1" or .schema == "hy2-vpn-probe/1"' "${TMPD}/mts.json" >/dev/null 2>&1 \
        || die "not a keenetic-vpn-probe.sh result (schema veiltrium-probe/1 expected)."
    now="$(date +%s)"
    install -d -m 700 "${STATE_DIR}"
    touch "${MTS_RECORDS}" "${MTS_RUNS}"; chmod 600 "${MTS_RECORDS}" "${MTS_RUNS}"
    n="$(jq '.servers | length' "${TMPD}/mts.json" 2>/dev/null || echo 0)"
    [[ "${n}" =~ ^[0-9]+$ ]] || n=0
    for (( i = 0; i < n; i++ )); do
        hdr="$(jq -r ".servers[${i}].run.h // \"\"" "${TMPD}/mts.json")"
        hmac="$(jq -r ".servers[${i}].run.mac // \"\"" "${TMPD}/mts.json")"
        jq -r ".servers[${i}].records[]? | [(.r // \"\"), (.mac // \"\")] | @tsv" "${TMPD}/mts.json" > "${TMPD}/mts-run.tsv"
        if [[ ! "${hdr}" =~ ${MTS_HEADER_RE} ]]; then invalid=$((invalid + 1)); continue; fi
        IFS='|' read -r _ f_ts f_run f_ip f_wan f_n f_hash <<<"${hdr}"
        if [[ "${f_ip}" != "${PROBE_SERVER}" ]]; then other=$((other + 1)); continue; fi
        if [[ "${hmac}" == "none" ]]; then manual=$((manual + 1)); continue; fi
        if [[ ! "${hmac}" =~ ^[0-9a-f]{64}$ || "${hmac}" != "$(hmac_sha256_hex "${PROBE_KEY}" "${hdr}")" ]]; then
            bad=$((bad + 1)); continue
        fi
        if (( 10#${f_ts} < now - MTS_MAX_AGE_DAYS * 86400 || 10#${f_ts} > now + 3600 )); then stale=$((stale + 1)); continue; fi
        if awk -v r="${f_run}" '$1 == r { f = 1 } END { exit !f }' "${MTS_RUNS}"; then dup=$((dup + 1)); continue; fi
        # the lines must be exactly the ones the header was signed over, each signed and well-formed
        cut -f1 "${TMPD}/mts-run.tsv" > "${TMPD}/mts-run.txt"
        ok=1
        if [[ "$(wc -l < "${TMPD}/mts-run.txt")" != "$(( 10#${f_n} ))" || "$(sha256sum < "${TMPD}/mts-run.txt" | cut -c1-64)" != "${f_hash}" ]]; then
            ok=0
        else
            while IFS=$'\t' read -r rec mac; do
                if [[ ! "${rec}" =~ ${MTS_RECORD_RE} || "${rec}" != "v2|${f_ts}|${f_run}|${f_ip}|${f_wan}|"* || \
                      "${mac}" != "$(hmac_sha256_hex "${PROBE_KEY}" "${rec}")" ]]; then
                    ok=0; break
                fi
            done < "${TMPD}/mts-run.tsv"
        fi
        if (( ok == 0 )); then bad=$((bad + 1)); continue; fi
        cat "${TMPD}/mts-run.txt" >> "${MTS_RECORDS}"
        printf '%s %s\n' "${f_run}" "$(( 10#${f_ts} ))" >> "${MTS_RUNS}"
        acc=$((acc + 10#${f_n})); runs=$((runs + 1))
    done
    # keep the files small
    tail -n 500 "${MTS_RECORDS}" > "${MTS_RECORDS}.new"; mv -f "${MTS_RECORDS}.new" "${MTS_RECORDS}"; chmod 600 "${MTS_RECORDS}"
    # run ids are kept as long as their results could still be accepted (age window + 1 day)
    awk -v min="$(( now - (MTS_MAX_AGE_DAYS + 1) * 86400 ))" 'NF == 2 && $2 >= min' "${MTS_RUNS}" > "${MTS_RUNS}.new"
    mv -f "${MTS_RUNS}.new" "${MTS_RUNS}"; chmod 600 "${MTS_RUNS}"
    if (( runs > 0 )); then
        install -m 600 "${TMPD}/mts.json" "${MTS_LAST_IMPORT}"
    fi
    info "Home-network probe results for ${PROBE_SERVER}: ${runs} run(s), ${acc} result lines accepted (signed by this server's probe profile)"
    if (( other > 0 )); then info "${other} for other servers (import the same file on each server)"; fi
    if (( dup > 0 )); then info "${dup} run(s) imported before: ignored (no replays)"; fi
    if (( manual > 0 )); then warn "${manual} unsigned run(s): not used"; fi
    if (( bad > 0 )); then warn "${bad} run(s) with a wrong signature, or lines added, removed or changed: rejected"; fi
    if (( stale > 0 )); then warn "${stale} run(s) older than ${MTS_MAX_AGE_DAYS} days or from the future: rejected"; fi
    if (( invalid > 0 )); then warn "${invalid} malformed run(s) (or from an older probe version): rejected"; fi
    (( runs > 0 || dup > 0 ))
}
