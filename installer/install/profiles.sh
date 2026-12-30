# ---- Home-network probe profile ----------------------------------------------
load_probe_env
# a new key with new passwords: a leaked old profile can no longer sign results
if [[ -z "${PROBE_KEY}" || "${VT_RECONFIGURE}" == "1" ]]; then PROBE_KEY="$(openssl rand -hex 32)"; fi
PROBE_SERVER="${PUBLIC_IP}"
install -m 600 /dev/null "${PROBE_ENV}.new"
printf 'PROBE_KEY=%q\nPROBE_SERVER=%q\n' "${PROBE_KEY}" "${PROBE_SERVER}" > "${PROBE_ENV}.new"
mv -f "${PROBE_ENV}.new" "${PROBE_ENV}"
write_probe_profile

# ---- Connection details -----------------------------------------------------
write_client_files
