remove_old_names

# ---- Report (no secrets) ------------------------------------------------------
build_report > "${TMPD}/report.json"
install -m 600 "${TMPD}/report.json" "${REPORT_FILE}"

REBOOT_NOTE=""
[[ -f /run/reboot-required ]] && REBOOT_NOTE="yes"

printf '\n\033[1;32m================== DONE ==================\033[0m\n'
# The details go to the terminal only (not into the log). A dropped session is fine:
# everything is in the file.
trap '' PIPE
cat "${CLIENT_FILE}" >&7 2>/dev/null || true
printf '\n(The connection details above are not in the log; they are in %s.)\n' "${CLIENT_FILE}"
if (( FEED_CREATED )) && [[ -t 7 ]]; then
    # The URL is a bearer credential. A batch install must not print it.
    printf '\nAutomatic sing-box updates for main (repeat with veiltrium subscription main)\n' >&7
    ( trap - EXIT ERR; feed_command main subscription "" ) >&7 2>/dev/null || true
fi
if (( PANEL_UP == 1 )) && [[ -s "${PANEL_FILE}" ]]; then
    printf '\n----------------------------------------------------------------------\n' >&7 2>/dev/null || true
    cat "${PANEL_FILE}" >&7 2>/dev/null || true
    printf '(The panel password is not in the log; it is in %s.)\n' "${PANEL_FILE}"
fi
printf '\n\033[1mTLS identities and proof:\033[0m\n'
if [[ -n "${R_SITE}" ]]; then
    info "VLESS Reality: SNI ${R_SITE}; server check: ${REALITY_VPS}; home network: $(mts_status reality "${R_SITE}")"
    if [[ -n "${R_DECISION}" ]]; then info "  ${R_DECISION}"; fi
fi
info "Hysteria 2: SNI ${HY2_SNI}, own self-signed certificate (pinned); server check: ${HY2_VPS}; home network: $(mts_status hysteria2 "${HY2_SNI}")"
info "  masquerade (HTTP/3 page for probers): ${HY2_MASQ_URL}"
if [[ "${TT_ENABLE}" == "1" ]]; then
    info "TrustTunnel: hostname ${T_SNI}, own self-signed certificate (in the link); server check: HTTP/2 ${TT_VPS_H2}, HTTP/3 ${TT_VPS_H3}"
fi
if (( IMPORTED == 1 )); then
    printf '\n\033[1mImported from the node at %s:\033[0m\n' "${IMPORT_OLD_IP}"
    info "same keys, passwords, UUIDs, certificates and server names: every link differs from the old one only by the"
    info "server address (${IMPORT_OLD_IP} -> ${PUBLIC_IP}); the name in the apps may differ if the country differs."
    info "The web panel password is new (the old one is not part of an export)."
fi
if (( ${#CHANGES[@]} )); then
    printf '\n\033[1mChanged in this run:\033[0m\n'
    for c in "${CHANGES[@]}"; do info "${c}"; done
fi
if (( ${#LINKS_CHANGED[@]} )); then
    printf '\n\033[33mUpdate on the clients:\033[0m\n'
    for c in "${LINKS_CHANGED[@]}"; do info "${c}"; done
fi
if (( ${#ROLLBACKS[@]} )); then
    printf '\n\033[33mRolled back:\033[0m\n'
    for c in "${ROLLBACKS[@]}"; do info "${c}"; done
    alert_notify rollback "an install run rolled back: $(printf '%s; ' "${ROLLBACKS[@]}")"
fi
info "Report without secrets: ${REPORT_FILE}"
printf '\n\033[1mServer protection:\033[0m\n'
info "firewall: open from outside only ${OPEN_PORTS}"
if (( SUB_AUTO )); then
    if (( SUB_READY )); then
        info "Automatic HTTPS subscriptions on $SUB_DOMAIN:$SUB_PORT. Keep TCP 80 reachable for renewals."
    else
        warn "Subscriptions pending. Allow TCP 80 and $SUB_PORT at the provider, then run veiltrium refresh-feeds."
    fi
fi
if [[ "${SCANNER_BLOCK}" == "1" ]]; then
    info "known scanner networks are blocked on proxy ports, list refreshed weekly"
fi
SSH_NOTE="attempt limits"
if (( HAVE_PSP == 1 )); then SSH_NOTE+=", PerSourcePenalties"; fi
if (( HAVE_FAIL2BAN == 1 )); then SSH_NOTE+=", fail2ban"; fi
info "SSH: password login kept; ${SSH_NOTE}"
info "Hysteria, Xray and TrustTunnel: separate users, systemd sandbox, no access to the server itself or private networks"
info "security updates install automatically; install log: ${LOG_FILE}"
info "everything above is saved in ${CLIENT_FILE} (root only)"
info "short command on this server: veiltrium help   (veiltrium qr main: QR codes of the links)"
info "Tip: since SSH password login stays on, make the password long: 16+ characters."
if (( CHECK_FAIL != 0 )); then
    printf '\n\033[1;33m! Some checks failed; send the output above.\033[0m\n'
    if [[ -n "${REBOOT_NOTE}" ]]; then info "Updates require a reboot: once this is sorted out, reboot the server (reboot)."; fi
    exit 2
fi
if [[ -n "${REBOOT_NOTE}" && "${VT_AUTO_REBOOT}" == "1" && "${NODE_EXISTED}" == "0" ]]; then
    shutdown -r +1 "Veiltrium: reboot after updates" >/dev/null 2>&1 || true
    printf '\n\033[33m! Updates require a reboot: the server will reboot in 1 minute, the services will start on their own.\033[0m\n'
    info "To cancel: shutdown -c   (then the reboot happens at night at ${AUTO_REBOOT_TIME})"
elif [[ -n "${REBOOT_NOTE}" ]]; then
    # a working node: no reboot in the middle of the day (clients would drop)
    printf '\n\033[33m! Updates require a reboot: reboot the server (reboot) or it will do so at night at %s.\033[0m\n' "${AUTO_REBOOT_TIME}"
fi
exit 0
# ==== VEILTRIUM END ====
