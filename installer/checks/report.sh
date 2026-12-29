# ---- Report (no secrets) ----------------------------------------------------
# Writes the report JSON to stdout from the global R_*/H_*/T_* results.
build_report() {
    local sel='null' russia_file="${RUSSIA_FILE}"
    if [[ -s "${TMPD}/selection.json" ]]; then sel="$(cat "${TMPD}/selection.json")"
    elif [[ -s "${SELECTION_FILE}" ]]; then sel="$(cat "${SELECTION_FILE}")"; fi
    if [[ "${MODE}" == "diagnose" && -s "${TMPD}/russia.json" ]]; then russia_file="${TMPD}/russia.json"; fi
    jq -n --arg now "$(date -u +%FT%TZ)" --arg version "${SCRIPT_VERSION}" --arg mode "${MODE}" \
        --arg server "${PUBLIC_IP:-}" --arg label "${LABEL}" --arg n_clients "${#CL_NAMES[@]}" --arg standby "${N_STANDBY}" \
        --argjson awg "$(awg_status_json)" --argjson routing "$(routing_json)" \
        --arg h_auth "${H_AUTH:-}" \
        --arg r_enabled "${REALITY_ENABLE}" --arg r_site "${R_SITE:-}" --arg r_port "${REALITY_PORT}" \
        --arg r_vps "${REALITY_VPS:-untested}" --arg r_fallback "${RP_FALLBACK:-untested}" \
        --arg r_mts "$(mts_status reality "${R_SITE:-none}")" --arg r_decision "${R_DECISION:-}" \
        --arg r_top3 "${R_TOP3:-}" --arg r_cand_source "${CAND_SOURCE:-}" \
        --arg h_sni "${HY2_SNI:-${H_SNI:-}}" --arg h_port "${HY2_PORT}" --arg h_masq "${HY2_MASQ_URL:-}" \
        --arg h_masq_mode "${H_MASQ:-}" --arg h_cert_sha "${CERT_SHA:-}" --arg h_spki "${PK_SHA:-}" \
        --arg h_not_after "${H_NOT_AFTER:-}" --arg h_vps "${HY2_VPS:-untested}" \
        --arg h_mts "$(mts_status hysteria2 "${HY2_SNI:-${H_SNI:-none}}")" \
        --arg t_enabled "${TT_ENABLE}" --arg t_sni "${T_SNI:-}" --arg t_port "${TT_PORT}" \
        --arg t_cert_sha "${TT_CERT_SHA:-}" --arg t_h2 "${TT_VPS_H2:-untested}" --arg t_h3 "${TT_VPS_H3:-untested}" \
        --arg t_mts_h2 "$(mts_status tt_h2 "${T_SNI:-none}")" --arg t_mts_h3 "$(mts_status tt_h3 "${T_SNI:-none}")" \
        --arg changes "$(printf '%s\n' "${CHANGES[@]+"${CHANGES[@]}"}")" \
        --arg links "$(printf '%s\n' "${LINKS_CHANGED[@]+"${LINKS_CHANGED[@]}"}")" \
        --arg rollbacks "$(printf '%s\n' "${ROLLBACKS[@]+"${ROLLBACKS[@]}"}")" \
        --argjson selection "${sel}"         --argjson russia "$(jq -c '{verdict, checked_at, networks, bad_streak: (.bad_streak // 0)}' "${russia_file}" 2>/dev/null || echo null)" '
        def lines: split("\n") | map(select(length > 0));
        def proof($vps; $mts): {vps_verified: ($vps == "verified" or $vps == "ok"), vps: $vps,
            mts_verified: ($mts == "ok"), mts: $mts};
        {
          schema: "veiltrium-report/1", generated_at: $now, script_version: $version, mode: $mode,
          server: $server, node_name: $label, standby: ($standby | split(",") | map(select(length > 0))),
          clients: {added: ($n_clients | tonumber), hysteria_auth: $h_auth},
          reality:(if $r_enabled == "1" then ({
              sni: $r_site, port: ($r_port | tonumber), candidates_source: $r_cand_source,
              decision: $r_decision, top3: ($r_top3 | split(" ") | map(select(length > 0))),
              fallback_real_certificate: $r_fallback, selection: $selection
            } + proof($r_vps; $r_mts)) else {enabled: false} end),
          hysteria2: ({
              sni: $h_sni, port: ($h_port | tonumber), tls_mode: "self_signed_pinned",
              certificate_sha256: $h_cert_sha, public_key_sha256_base64: $h_spki, certificate_not_after: $h_not_after,
              masquerade: {type: "proxy", url: $h_masq, mode: $h_masq_mode,
                note: "HTTP/3 masquerade behind a self-signed certificate: an active prober sees that the certificate is not the real one"},
              awg_manager_note: "AWG Manager ignores pinSHA256 in hysteria2:// links and connects without certificate verification; import the sing-box JSON (section 6 of the client file) instead"
            } + proof($h_vps; $h_mts)),
          trusttunnel: (if $t_enabled == "1" then {
              hostname: $t_sni, port: ($t_port | tonumber), tls_mode: "self_signed_embedded_in_link",
              certificate_sha256: $t_cert_sha,
              h2: proof($t_h2; $t_mts_h2), h3: proof($t_h3; $t_mts_h3)
            } else {enabled: false} end),
          amneziawg: $awg, routing: $routing, reachable_from_russia: $russia,
          changes: ($changes | lines), links_to_update: ($links | lines), rollbacks: ($rollbacks | lines)
        }'
}
