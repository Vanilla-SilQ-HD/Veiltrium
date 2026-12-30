# =============================================================================
# Install / update / repair
# =============================================================================
# One previous run is kept as .1; older logs are dropped. The connection details
# (passwords, keys) are printed to the terminal only, never into the log.
if [[ -f "${LOG_FILE}" ]]; then mv -f "${LOG_FILE}" "${LOG_FILE}.1"; fi
: > "${LOG_FILE}"
chmod 600 "${LOG_FILE}"
# tee -p: if SSH drops, tee does not die and keeps writing the log, so the
# install runs to the end; the result stays in the log and /root/veiltrium/client.txt.
TEE_ARGS=(-i -a)
if tee -p /dev/null </dev/null >/dev/null 2>&1; then TEE_ARGS=(-i -p -a); fi
exec 7>&1
# tee must not inherit the lock (fd 9): a killed installer has to release it at once.
exec > >(tee "${TEE_ARGS[@]}" "${LOG_FILE}" 7>&- 9>&-) 2>&1
TEE_PID=$!
banner
printf '\n===== Veiltrium %s (veiltrium.sh): %s =====\n' "${SCRIPT_VERSION}" "$(date -Is)"

TMPD="$(mktemp -d /root/.veiltrium.XXXXXX)"
chmod 700 "${TMPD}"
