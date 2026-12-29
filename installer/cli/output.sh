# ---- Machine interface (--json -: JSON on stdout, for the panel) ------------
# With "--json -" the human output goes to stderr and the JSON document to fd 8 (stdout).
json_emit() {
    if [[ "${JSON_OUT}" == "-" ]]; then cat >&8; else cat > "${JSON_OUT}"; fi
}

# Machine-readable progress of a client change (VEILTRIUM_PROGRESS=1), on stderr.
step_mark() {
    if [[ "${VEILTRIUM_PROGRESS:-0}" == "1" ]]; then printf '::step %s\n' "$1" >&2; fi
    return 0
}
