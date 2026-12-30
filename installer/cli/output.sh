# ---- Machine interface (--json -: JSON on stdout, for the panel) ------------
# With "--json -" the human output goes to stderr and the JSON document to fd 8 (stdout).
json_emit() {
    local tmp
    if [[ "${JSON_OUT}" == "-" ]]; then
        cat >&8
    elif [[ ( "${MODE:-}" == show-client || "${MODE:-}" == subscribe || "${MODE:-}" == subscription ) && "${JSON_OUT}" != /dev/null ]]; then
        tmp="$(mktemp -- "${JSON_OUT}.XXXXXXXX")" || die "Cannot create a private client document."
        if ! cat > "${tmp}" || ! jq -e 'type == "object"' "${tmp}" >/dev/null || ! mv -fT -- "${tmp}" "${JSON_OUT}"; then
            rm -f -- "${tmp}"
            die "Cannot write the client document."
        fi
    else
        cat > "${JSON_OUT}"
    fi
}

# Machine-readable progress of a client change (VEILTRIUM_PROGRESS=1), on stderr.
step_mark() {
    if [[ "${VEILTRIUM_PROGRESS:-0}" == "1" ]]; then printf '::step %s\n' "$1" >&2; fi
    return 0
}
