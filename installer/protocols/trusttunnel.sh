# TrustTunnel credentials ($1 = file): the main client first, then the added ones.
tt_credentials_toml() {
    local i
    {
        printf '[[client]]\nusername = "%s"\npassword = "%s"\n' "${T_USER}" "${T_PASS}"
        for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
            if [[ "${CL_STATE[i]:-}" == "disabled" ]]; then continue; fi
            printf '\n[[client]]\nusername = "%s"\npassword = "%s"\n' "${CL_NAMES[i]}" "${CL_TPASS[i]}"
        done
    } > "$1"
}

# tt:// link of TrustTunnel user $1, built by the endpoint itself (the certificate is
# embedded). Prints nothing if the export failed (the reason is in ${TMPD}/tt-link.err).
# $2 = server address (default: this node), $3 = link name (default: the node name):
# a standby server gets its own link from the same endpoint.
tt_export_link() {
    "${TT_BIN}" "${TT_DIR}/vpn.toml" "${TT_DIR}/hosts.toml" -c "$1" -a "${2:-${PUBLIC_IP}}:${TT_PORT}" \
        --name "${3:-${LABEL}}" > "${TMPD}/tt-link.txt" 2>"${TMPD}/tt-link.err" || true
    grep -m1 -oE 'tt://[^[:space:]]+' "${TMPD}/tt-link.txt" || true
    rm -f "${TMPD}/tt-link.txt"
    return 0
}
