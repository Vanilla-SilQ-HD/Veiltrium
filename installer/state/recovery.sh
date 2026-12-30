# ---- Crash safety: proxy and firewall changes are transactional --------------
# Before a change, the files it may replace are copied to ${TXN_DIR}/<name> and
# a "pending" marker is set. The change is committed only after a real client
# check. Otherwise the previous files come back, without anyone running the
# installer again:
#   - error, Ctrl+C, SIGTERM: right away (EXIT trap);
#   - SIGKILL, a hung run: a systemd timer (${WATCHDOG_UNIT}) checks every 30 s and
#     restores as soon as the installer no longer holds its lock;
#   - power loss, reboot: veiltrium-recover.service, before the proxies start;
#   - and the next installer run, as a last resort.
RECOVER_SCRIPT='#!/usr/bin/env bash
# veiltrium: puts back the files of a change that did not finish.
#   --boot      at boot, before the proxy services start
#   --watchdog  from a timer while a change is pending (only if the installer is gone)
#   --now       from the installer itself
# A second argument limits it to one change (reality, hysteria, trusttunnel).
set -u
D=/var/lib/veiltrium/txn
mode="${1:---watchdog}"; only="${2:-}"
if [[ "${mode}" == --watchdog ]]; then
    exec 9>/run/veiltrium.lock
    flock -n 9 || exit 0
    tries=$(( $(cat "${D}/.tries" 2>/dev/null || echo 0) + 1 ))
    echo "${tries}" > "${D}/.tries"
    if (( tries > 20 )); then
        echo "veiltrium-recover: giving up after 20 attempts; the boot service or the next installer run retries" >&2
        systemctl stop veiltrium-watchdog.timer >/dev/null 2>&1
        exit 1
    fi
fi
shopt -s nullglob
for t in "${D}"/*/; do
    t="${t%/}"; name="${t##*/}"
    [[ -f "${t}/pending" ]] || continue
    [[ -z "${only}" || "${only}" == "${name}" ]] || continue
    if [[ "${name}" == amneziawg && -f "${t}/disable" && "${mode}" != --boot ]]; then
        # The installed executable must still be present for ExecStopPost.
        systemctl disable --now veiltrium-awg.service >/dev/null 2>&1
    fi
    n=0; failed=0
    while IFS= read -r path; do
        n=$((n + 1))
        if [[ -f "${t}/f${n}" ]]; then
            if cp -p "${t}/f${n}" "${path}.vt-restore" && cmp -s "${t}/f${n}" "${path}.vt-restore"; then
                mv -f "${path}.vt-restore" "${path}" || failed=1
            else
                rm -f "${path}.vt-restore"; failed=1
            fi
        else
            rm -f "${path}" || failed=1
        fi
    done < "${t}/files"
    sync
    if (( failed )); then
        echo "veiltrium-recover: could not restore all ${name} files (disk full?); will retry" >&2
        continue
    fi
    if [[ "${name}" == amneziawg ]]; then
        # The old rules and service credential have been restored together.
        systemctl daemon-reload
        if [[ "${mode}" != --boot ]]; then
            nft -f /etc/nftables.conf || continue
        fi
        if [[ -f "${t}/disable" ]]; then
            systemctl disable veiltrium-awg.service >/dev/null 2>&1
        else
            systemctl enable veiltrium-awg.service >/dev/null 2>&1
        fi
    fi
    while IFS= read -r svc; do
        if [[ -f "${t}/disable" ]]; then
            systemctl disable "${svc}" >/dev/null 2>&1
            systemctl --no-block stop "${svc}" >/dev/null 2>&1
        elif [[ "${mode}" != --boot ]]; then
            systemctl reset-failed "${svc}" >/dev/null 2>&1
            if [[ "${svc}" == nftables.service ]] && systemctl is-active --quiet nftables.service; then
                # Restarting nftables would also stop its dependent tunnel.
                systemctl reload nftables.service >/dev/null 2>&1 || failed=1
            else
                systemctl restart "${svc}" >/dev/null 2>&1
            fi
        fi
    done < "${t}/services"
    if (( failed )); then continue; fi
    rm -f "${t}/pending"
    sync
    logger -t veiltrium-recover "restored the previous ${name} settings after an interrupted change" 2>/dev/null
    echo "veiltrium-recover: restored the previous ${name} settings"
done
if [[ "${mode}" != --boot ]] && ! compgen -G "${D}/*/pending" >/dev/null; then
    systemctl stop veiltrium-watchdog.timer >/dev/null 2>&1
    rm -f "${D}/.tries"
fi
# temp dirs of a killed installer run (client configs with keys); none is running now
if [[ "${mode}" != --now ]]; then rm -rf /root/.veiltrium.* 2>/dev/null; fi
exit 0
'

install_recover() {
    printf '%s' "${RECOVER_SCRIPT}" > "${RECOVER_BIN}.new"
    chmod 700 "${RECOVER_BIN}.new"
    mv -f "${RECOVER_BIN}.new" "${RECOVER_BIN}"
    cat > /etc/systemd/system/veiltrium-recover.service.new <<EOF
# veiltrium: restore the settings of a change interrupted by a reboot or power loss
[Unit]
Description=Restore settings of an interrupted Veiltrium change
After=local-fs.target
Before=nftables.service hysteria-server.service xray.service trusttunnel.service veiltrium-awg.service
ConditionPathExistsGlob=${TXN_DIR}/*/pending

[Service]
Type=oneshot
ExecStart=${RECOVER_BIN} --boot

[Install]
WantedBy=multi-user.target
EOF
    if ! cmp -s /etc/systemd/system/veiltrium-recover.service.new /etc/systemd/system/veiltrium-recover.service 2>/dev/null; then
        mv -f /etc/systemd/system/veiltrium-recover.service.new /etc/systemd/system/veiltrium-recover.service
        systemctl daemon-reload
    else
        rm -f /etc/systemd/system/veiltrium-recover.service.new
    fi
    systemctl enable veiltrium-recover.service >/dev/null 2>&1 || true
}

txn_pending() { compgen -G "${TXN_DIR}/*/pending" >/dev/null; }

txn_begin() {   # $1 name, $2 service, $3... files the change may replace
    local name="$1" svc="$2" d f n=0 had=0
    shift 2
    d="${TXN_DIR}/${name}"
    rm -rf -- "${d}"
    install -d -m 700 "${TXN_DIR}" "${d}"
    : > "${d}/files"
    for f in "$@"; do
        n=$((n + 1))
        printf '%s\n' "${f}" >> "${d}/files"
        if [[ -f "${f}" ]]; then
            cp -p -- "${f}" "${d}/f${n}" || die "could not back up ${f} (disk full?); nothing was changed."
            had=1
        fi
    done
    printf '%s\n' "${svc}" > "${d}/services"
    if [[ "${name}" == amneziawg && ! -s "${AWG_SERVER}" ]]; then had=0; fi
    if (( had == 0 )); then : > "${d}/disable"; fi   # nothing existed before: restoring means "off"
    sync
    printf '%s\n' "$$" > "${d}/pending"
    sync
    TXN_OPEN+=("${name}")
    if ! systemctl is-active --quiet "${WATCHDOG_UNIT}.timer"; then
        systemctl reset-failed "${WATCHDOG_UNIT}.timer" "${WATCHDOG_UNIT}.service" >/dev/null 2>&1 || true
        systemd-run --quiet --unit="${WATCHDOG_UNIT}" --on-active=30s --on-unit-active=30s \
            --timer-property=AccuracySec=5s --description="Veiltrium: restore an interrupted change" \
            "${RECOVER_BIN}" --watchdog >/dev/null 2>&1 \
            || warn "could not arm the rollback timer; an interrupted change is restored at boot or by the next run"
    fi
    return 0
}
txn_close() {   # $1 name
    local -a keep=()
    local t
    rm -f "${TXN_DIR}/$1/pending"
    sync
    # the copies of the previous files are not needed any more (and may hold old secrets)
    rm -f "${TXN_DIR}/$1"/f[0-9]*
    for t in "${TXN_OPEN[@]+"${TXN_OPEN[@]}"}"; do [[ "${t}" == "$1" ]] || keep+=("${t}"); done
    TXN_OPEN=("${keep[@]+"${keep[@]}"}")
    if ! txn_pending; then systemctl stop "${WATCHDOG_UNIT}.timer" >/dev/null 2>&1 || true; fi
    return 0
}
txn_commit() { txn_close "$1"; }
txn_restore() {
    "${RECOVER_BIN}" --now "$1" || true
    if [[ -e "${TXN_DIR}/$1/pending" ]]; then
        # keep the marker and the backup: the watchdog, the boot service or the next run retries
        TXN_OPEN=()
        die "could not restore the previous $1 settings (disk full?); they are kept in ${TXN_DIR}/$1 and restored automatically later."
    fi
    txn_close "$1"
}
recover_interrupted() {
    if txn_pending && [[ -x "${RECOVER_BIN}" ]]; then
        warn "A previous run was interrupted while changing settings; restoring the settings from before it."
        "${RECOVER_BIN}" --now || true
        if txn_pending; then
            die "the settings of an interrupted change could not be restored yet (disk full?); nothing else was changed. See ${TXN_DIR}."
        fi
    fi
    return 0
}
