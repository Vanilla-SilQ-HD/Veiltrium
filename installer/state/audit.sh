# ---- Audit log ----------------------------------------------------------------
# One line per action that changes the node (add-client, remove-client, reset-client,
# export, import, install, uninstall, panel-password, traffic-reset): time, source (cli, or panel when
# the panel's root helper runs it), action, target, result (ok, rolled-back, failed).
# Never a secret: the target is a client name or the base name of a file.
audit_line() {   # $1 = action, $2 = target ("" = none), $3 = ok | rolled-back | failed
    local src="${VEILTRIUM_SOURCE:-cli}" target="${2:-}" result="${3:-failed}"
    [[ "${src}" == "cli" || "${src}" == "panel" ]] || src="cli"
    [[ "$1" =~ ^[a-z][a-z-]{0,30}$ ]] || return 1
    [[ "${target}" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || target="-"
    [[ "${result}" == "ok" || "${result}" == "rolled-back" ]] || result="failed"
    printf '%s source=%s action=%s target=%s result=%s\n' "$(date -u +%FT%TZ)" "${src}" "$1" "${target}" "${result}"
}

audit_append() {   # the same arguments; a log that cannot be written never fails the action
    local line
    line="$(audit_line "$@")" || return 0
    install -d -m 750 "${AUDIT_DIR}" 2>/dev/null || return 0
    if [[ ! -e "${AUDIT_LOG}" ]]; then install -m 640 /dev/null "${AUDIT_LOG}" 2>/dev/null || return 0; fi
    printf '%s\n' "${line}" >> "${AUDIT_LOG}" 2>/dev/null || true
    return 0
}

# The directory, the file and the monthly rotation (6 kept), if logrotate is installed.
audit_setup() {
    install -d -m 750 "${AUDIT_DIR}"
    if [[ ! -e "${AUDIT_LOG}" ]]; then install -m 640 /dev/null "${AUDIT_LOG}"; fi
    if [[ -d "$(dirname "${LOGROTATE_FILE}")" ]] && command -v logrotate >/dev/null 2>&1; then
        cat > "${LOGROTATE_FILE}.new" <<EOF
# veiltrium: the audit log of the actions on this node
${AUDIT_LOG} {
    monthly
    rotate 6
    missingok
    notifempty
    compress
    delaycompress
    create 640 root root
}
EOF
        if cmp -s "${LOGROTATE_FILE}.new" "${LOGROTATE_FILE}" 2>/dev/null; then rm -f "${LOGROTATE_FILE}.new"
        else mv -f "${LOGROTATE_FILE}.new" "${LOGROTATE_FILE}"; fi
    fi
    return 0
}

audit_show() {   # $1 = how many lines; JSON_OUT set: a JSON array
    local n="$1"
    if [[ -n "${JSON_OUT}" ]]; then
        { tail -n "${n}" "${AUDIT_LOG}" 2>/dev/null || true; } | jq -R -s -c '
            split("\n") | map(select(length > 0) | split(" ") |
                {time: .[0]} + (.[1:] | map(capture("^(?<k>[a-z]+)=(?<v>.*)$") | {(.k): .v}) | add // {}))' | json_emit
    elif [[ -s "${AUDIT_LOG}" ]]; then
        tail -n "${n}" "${AUDIT_LOG}"
    else
        info "The audit log is empty (${AUDIT_LOG})."
    fi
    return 0
}
