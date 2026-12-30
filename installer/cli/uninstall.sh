# ---- Uninstall (--uninstall) -------------------------------------------------
# Removes what Veiltrium created for the VPN. Fixed lists only: nothing is found by a
# pattern. SSH settings, fail2ban, automatic updates, journald and the kernel hardening
# stay (uninstall_kept_paths); so does the audit log.
UNINSTALL_UNITS=(veiltrium-feeds.service veiltrium-feeds-refresh.service veiltrium-feeds-refresh.timer
    hysteria-server.service xray.service trusttunnel.service veiltrium-awg.service
    veiltrium-panel.service veiltrium-helper.socket veiltrium-helper@.service
    veiltrium-recover.service veiltrium-scanner-block.service veiltrium-scanner-block.timer
    veiltrium-russia-check.service veiltrium-russia-check.timer
    veiltrium-watch.service veiltrium-watch.timer veiltrium-traffic.service veiltrium-traffic.timer)
# created by systemd-run (a change in progress, a Reality trial): gone after a stop
UNINSTALL_RUNTIME_UNITS=(veiltrium-watchdog.timer veiltrium-watchdog.service
    veiltrium-trial-end.timer veiltrium-trial-end.service)
UNINSTALL_USERS=(veiltrium-feeds hysteria xray trusttunnel veiltrium-awg veiltrium-panel)

# Every path that is removed, one per line (files, directories, binaries, unit files).
uninstall_paths() {
    local u
    for u in "${UNINSTALL_UNITS[@]}"; do printf '/etc/systemd/system/%s\n' "${u}"; done
    printf '%s\n' /etc/systemd/system/veiltrium-recover.service.new \
        "${TRIAL_DROPIN}" "${RUN_DIR}" "${HELPER_SOCK%/*}" \
        /var/lib/systemd/timers/stamp-veiltrium-scanner-block.timer \
        /var/lib/systemd/timers/stamp-veiltrium-russia-check.timer \
        /var/lib/systemd/timers/stamp-veiltrium-watch.timer /var/lib/systemd/timers/stamp-veiltrium-traffic.timer \
        "${SUB_DIR}" /var/lib/systemd/timers/stamp-veiltrium-feeds-refresh.timer \
        "${CLI_BIN}" "${CLI_BIN}.new" "${TRAFFIC_LOCK}" \
        "${HY2_BIN}" "${XRAY_BIN}" "${TT_BIN}" "${PANEL_BIN}" "${SCANNER_BIN}" "${RECOVER_BIN}" \
        "${HY2_DIR}" "${XRAY_DIR}" "${TT_DIR}" "${SCANNER_DIR}" "${PANEL_ETC}" "${STATE_DIR}" "${PANEL_LIB}" \
        /var/lib/hysteria "${VT_ROOT_DIR}" \
        /etc/needrestart/conf.d/50-veiltrium.conf /etc/nftables.conf.vt-new \
        "${LOG_FILE}" "${LOG_FILE}.1"
}

# What stays, one per line: settings that protect the server whatever runs on it.
uninstall_kept_paths() {
    printf '%s\n' /etc/ssh/sshd_config.d/00-veiltrium-hardening.conf \
        /etc/fail2ban/jail.d/veiltrium-sshd.local \
        /etc/apt/apt.conf.d/52veiltrium-unattended-upgrades /etc/apt/apt.conf.d/20auto-upgrades \
        /etc/systemd/journald.conf.d/50-veiltrium.conf \
        /etc/sysctl.d/99-zz-veiltrium-hardening.conf /etc/modules-load.d/veiltrium-bbr.conf \
        "${AUDIT_DIR}" "${LOGROTATE_FILE}" /etc/nftables.conf /etc/nftables.conf.orig-veiltrium
}

# True for paths the uninstall must never remove.
uninstall_protected() {
    case "$1" in
        /etc/ssh|/etc/ssh/*|/etc/fail2ban|/etc/fail2ban/*|/etc/apt|/etc/apt/*|/etc/sysctl.d|/etc/sysctl.d/*) return 0 ;;
        /etc/modules-load.d|/etc/modules-load.d/*|/etc/systemd/journald.conf.d|/etc/systemd/journald.conf.d/*) return 0 ;;
        /etc/default|/etc/default/*|/etc/logrotate.d|/etc/logrotate.d/*|/etc/nftables.conf|/etc/nftables.conf.orig-*) return 0 ;;
        /var/log|/var/log/veiltrium|/var/log/veiltrium/*|/root|/root/.ssh|/root/.ssh/*) return 0 ;;
    esac
    return 1
}

# Removes one path of the fixed list: absolute, at least two components, not protected.
uninstall_rm() {
    local p="$1"
    if [[ "${p}" != /*/* || "${p}" == *..* || "${p}" == *[[:space:]]* ]] || uninstall_protected "${p}"; then
        warn "Refusing to remove '${p}'."
        return 0
    fi
    if [[ -e "${p}" || -L "${p}" ]]; then rm -rf -- "${p}"; info "removed ${p}"; fi
    return 0
}

# A system account that looks like the one this installer made (system uid, no login shell).
uninstall_user_ours() {
    local ent uid shell
    ent="$(getent passwd "$1" 2>/dev/null || true)"
    [[ -n "${ent}" ]] || return 1
    uid="$(cut -d: -f3 <<<"${ent}")"; shell="$(cut -d: -f7 <<<"${ent}")"
    [[ "${uid}" =~ ^[0-9]+$ ]] && (( uid < 1000 )) && [[ "${shell}" == "/usr/sbin/nologin" ]]
}

# stdin: /etc/nftables.conf; stdout: the same without what Veiltrium wrote (its table, the
# include of the scanner list and its comment lines). Every other line stays.
nft_conf_strip() {
    awk -v inc="include \"${SCANNER_FILE}\"" '
        skip { if ($0 ~ /^}/) skip = 0; next }
        /^table inet veiltrium[ \t]*\{/ { skip = 1; next }
        /^table inet veiltrium[ \t]*$/ || /^delete table inet veiltrium[ \t]*$/ { next }
        /^# veiltrium:/ || /^# Only our own table is recreated/ { next }
        $0 == inc { next }
        { print }'
}

# The live table goes; /etc/nftables.conf loses our parts and is checked with nft -c
# before it replaces the file. If nothing else was in it, the original saved at install
# time (if there is one) comes back. The nftables service is not reloaded here.
uninstall_firewall() {
    local conf="/etc/nftables.conf" new="/etc/nftables.conf.vt-new" orig="/etc/nftables.conf.orig-veiltrium" restored=0
    nft delete table inet veiltrium >/dev/null 2>&1 || true
    [[ -f "${conf}" ]] || return 0
    grep -qE 'veiltrium' "${conf}" || return 0
    nft_conf_strip < "${conf}" > "${new}"
    if ! grep -qvE '^[[:space:]]*(#.*)?$' "${new}" && [[ -f "${orig}" ]]; then
        cp -p "${orig}" "${new}"; restored=1
    else
        chmod --reference="${conf}" "${new}" 2>/dev/null || chmod 600 "${new}"
    fi
    if ! nft -c -f "${new}" >/dev/null 2>&1; then
        rm -f "${new}"
        warn "The firewall file ${conf} was not changed (the edited copy did not pass nft -c); remove the veiltrium table and the include line by hand."
        return 0
    fi
    mv -f "${new}" "${conf}"
    if (( restored == 1 )); then
        rm -f "${orig}"
        info "restored the original ${conf} (saved at install time)"
    else
        info "removed the veiltrium table and the scanner list include from ${conf}"
    fi
    return 0
}

uninstall_present() {
    local p u
    while IFS= read -r p; do
        if [[ -e "${p}" || -L "${p}" ]]; then return 0; fi
    done < <(uninstall_paths)
    for u in "${UNINSTALL_USERS[@]}"; do
        if uninstall_user_ours "${u}"; then return 0; fi
    done
    if nft list table inet veiltrium >/dev/null 2>&1; then return 0; fi
    if grep -qs 'veiltrium' /etc/nftables.conf; then return 0; fi
    return 1
}

uninstall_confirm() {
    local ans=""
    if [[ "${VT_YES:-}" == "uninstall" ]]; then return 0; fi
    printf '    Type "uninstall" to remove everything listed above: ' >&2
    if ! read -r ans 2>/dev/null </dev/tty; then
        printf '\n' >&2
        die "no terminal to confirm on; nothing was removed. Run it in a terminal, or set VT_YES=uninstall."
    fi
    [[ "${ans}" == "uninstall" ]] || die "not confirmed; nothing was removed."
    return 0
}

uninstall_kept_report() {
    local p any=0
    while IFS= read -r p; do
        if [[ -e "${p}" ]]; then
            if (( any == 0 )); then info "Left in place (remove by hand if you want):"; any=1; fi
            info "  ${p}"
        fi
    done < <(uninstall_kept_paths)
    if (( any == 1 )); then
        info "Also unchanged: the packages (fail2ban, nftables, jq, unattended-upgrades, ...), the service"
        info "state of ufw/apport (disabled by the installer), SSH logins and root."
    fi
    return 0
}

uninstall_main() {
    local p u svc
    if ! uninstall_present; then
        ok "Nothing to remove: no Veiltrium files, services or firewall rules found."
        uninstall_kept_report
        return 0
    fi
    printf '\nThis removes Veiltrium from this server:\n'
    info "services: hysteria-server, xray, trusttunnel, veiltrium-awg, veiltrium-panel, the panel helper, the timers and recovery units"
    info "programs: ${HY2_BIN}, ${XRAY_BIN}, ${TT_BIN}, ${PANEL_BIN}, ${SCANNER_BIN}, ${RECOVER_BIN}"
    info "settings and state: ${HY2_DIR}, ${XRAY_DIR}, ${TT_DIR}, ${SCANNER_DIR}, ${PANEL_ETC}, ${STATE_DIR}, ${PANEL_LIB}"
    info "the firewall table inet veiltrium and its lines in /etc/nftables.conf (everything but SSH becomes reachable"
    info "again unless another firewall is in place), the service users ${UNINSTALL_USERS[*]}"
    if [[ -d "${VT_ROOT_DIR}" ]]; then
        warn "${VT_ROOT_DIR} holds the client connection details, the probe profile and the panel password."
        warn "Anything not saved elsewhere is lost: every client stops working."
    fi
    info "It does NOT touch SSH, fail2ban, automatic updates, journald, the kernel hardening or the audit log."
    printf '\n'
    uninstall_confirm
    step_mark stop
    for svc in "${UNINSTALL_RUNTIME_UNITS[@]}"; do systemctl stop "${svc}" >/dev/null 2>&1 || true; done
    systemctl stop 'veiltrium-helper@*.service' >/dev/null 2>&1 || true
    for u in veiltrium-panel.service veiltrium-helper.socket veiltrium-feeds-refresh.timer veiltrium-feeds-refresh.service veiltrium-feeds.service veiltrium-russia-check.timer veiltrium-scanner-block.timer veiltrium-watch.timer veiltrium-traffic.timer \
             hysteria-server.service xray.service trusttunnel.service veiltrium-awg.service veiltrium-recover.service; do
        systemctl disable --now "${u}" >/dev/null 2>&1 || true
    done
    for u in "${UNINSTALL_UNITS[@]}"; do systemctl disable "${u}" >/dev/null 2>&1 || true; done
    step_mark remove
    uninstall_firewall
    while IFS= read -r p; do uninstall_rm "${p}"; done < <(uninstall_paths)
    rmdir "${TRIAL_DROPIN_DIR}" 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    for u in "${UNINSTALL_UNITS[@]}" "${UNINSTALL_RUNTIME_UNITS[@]}"; do systemctl reset-failed "${u}" >/dev/null 2>&1 || true; done
    for u in "${UNINSTALL_USERS[@]}"; do
        if uninstall_user_ours "${u}"; then
            userdel "${u}" >/dev/null 2>&1 || warn "could not remove the user ${u} (is a process of it still running?)"
            if getent group "${u}" >/dev/null 2>&1; then groupdel "${u}" >/dev/null 2>&1 || true; fi
            info "removed the user ${u}"
        fi
    done
    ok "Veiltrium removed."
    uninstall_kept_report
    return 0
}
