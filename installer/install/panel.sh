# =============================================================================
step 13 "Web panel"
PANEL_UP=0
# The panel's VLESS profile only if Xray runs with it (a rolled-back Reality change keeps the previous config;
# Reality that works with no site is stopped).
if [[ -n "${R_ADMIN_UUID}" ]] && { [[ -z "${R_SITE}" ]] || ! grep -F -- "\"${R_ADMIN_UUID}\"" "${XRAY_DIR}/config.json" >/dev/null 2>&1; }; then
    R_ADMIN_UUID=""
fi
PANEL_SKIPPED=0
if [[ "${PANEL_ENABLE}" != "1" ]]; then
    if systemctl cat veiltrium-panel.service >/dev/null 2>&1; then
        systemctl disable --now veiltrium-panel.service veiltrium-helper.socket >/dev/null 2>&1 || true
        info "The web panel was turned off (PANEL_ENABLE=0)."
        if [[ -s "${PANEL_FILE}" ]]; then panel_file_refresh "${PUBLIC_IP}"; fi   # no VPN profile in it any more
    else
        info "The web panel is off (PANEL_ENABLE=0)."
    fi
elif [[ -z "${SCRIPT_PATH}" || ! -f "${SCRIPT_PATH}" ]]; then
    warn "The web panel needs this script as a file (bash veiltrium.sh); skipped."
else
    case "${ARCH}" in
        amd64) PANEL_SHA="${PANEL_SHA256_AMD64}" ;;
        *) PANEL_SHA="${PANEL_SHA256_ARM64}" ;;
    esac
    PANEL_NEW=""
    if [[ -n "${PANEL_BINARY}" ]]; then
        [[ -f "${PANEL_BINARY}" ]] || die "PANEL_BINARY: no such file: ${PANEL_BINARY}"
        PANEL_NEW="${PANEL_BINARY}"
        warn "Web panel from a local file (PANEL_BINARY), not from a checksum-pinned release."
    elif [[ "${PANEL_SHA}" =~ ^[0-9a-f]{64}$ ]]; then
        # a matching version is not enough: the file itself must be the pinned one
        if [[ "$("${PANEL_BIN}" version 2>/dev/null || true)" != "${PANEL_VERSION#panel-v}" ]] \
            || ! sha_ok "${PANEL_BIN}" "${PANEL_SHA}"; then
            # The VPN is complete at this point: a failed download skips the panel, it does not fail the run.
            if fetch "https://github.com/Vanilla-SilQ-HD/Veiltrium/releases/download/${PANEL_VERSION}/veiltrium-panel-linux-${ARCH}" \
                "${TMPD}/veiltrium-panel"; then
                sha_ok "${TMPD}/veiltrium-panel" "${PANEL_SHA}" || die "web panel checksum mismatch; installation stopped."
                PANEL_NEW="${TMPD}/veiltrium-panel"
            else
                warn "Could not download the web panel (${PANEL_VERSION}) from GitHub: the VPN is not affected;"
                warn "run the script again later to install the panel."
                PANEL_SKIPPED=1
            fi
        fi
    fi
    if [[ -n "${PANEL_NEW}" || -x "${PANEL_BIN}" ]]; then
        if ! id -u veiltrium-panel >/dev/null 2>&1; then
            useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin veiltrium-panel
        fi
        RESTART_PANEL=0
        if [[ -n "${PANEL_NEW}" ]] && ! cmp -s "${PANEL_NEW}" "${PANEL_BIN}"; then
            install -m 755 "${PANEL_NEW}" "${PANEL_BIN}.new" && sync && mv -f "${PANEL_BIN}.new" "${PANEL_BIN}"
            RESTART_PANEL=1
        fi
        # the helper runs the copy of this script that installed the node
        install -d -m 755 "${PANEL_LIB}"
        if ! cmp -s "${SCRIPT_PATH}" "${PANEL_LIB}/veiltrium.sh"; then
            install -m 755 "${SCRIPT_PATH}" "${PANEL_LIB}/veiltrium.sh.new"
            mv -f "${PANEL_LIB}/veiltrium.sh.new" "${PANEL_LIB}/veiltrium.sh"
        fi
        PANEL_UNITS_BEFORE="$(cat /etc/systemd/system/veiltrium-helper.socket /etc/systemd/system/veiltrium-helper@.service \
            /etc/systemd/system/veiltrium-panel.service 2>/dev/null | sha256sum || true)"
        cat > /etc/systemd/system/veiltrium-helper.socket <<EOF
# veiltrium: root helper of the Veiltrium web panel (one request per connection)
[Unit]
Description=Veiltrium panel helper socket

[Socket]
ListenStream=${HELPER_SOCK}
SocketUser=root
SocketGroup=veiltrium-panel
SocketMode=0660
DirectoryMode=0755
Accept=yes
MaxConnections=8

[Install]
WantedBy=sockets.target
EOF
        cat > /etc/systemd/system/veiltrium-helper@.service <<EOF
# veiltrium: root helper of the Veiltrium web panel: runs only the requests it knows
[Unit]
Description=Veiltrium panel helper

[Service]
ExecStart=/bin/bash ${PANEL_LIB}/veiltrium.sh --helper
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStopSec=6min
EOF
        # Through VLESS Reality the browser names the server's address: the panel accepts that host name too.
        # (Only a panel that knows the option: an older one would not start with it.)
        PANEL_HOST_ARG=""
        if [[ -n "${R_ADMIN_UUID}" && "$("${PANEL_BIN}" 2>&1 || true)" == *"[--host IP]"* ]]; then
            PANEL_HOST_ARG=" --host ${PUBLIC_IP}"
        elif [[ -n "${R_ADMIN_UUID}" ]]; then
            warn "This web panel is too old for the way through the VPN; the SSH tunnel works. Run the script again later."
        fi
        cat > /etc/systemd/system/veiltrium-panel.service <<EOF
# veiltrium: Veiltrium web panel; 127.0.0.1 only, reached through an SSH tunnel or the panel's VLESS profile
[Unit]
Description=Veiltrium web panel
After=network.target veiltrium-helper.socket
Wants=veiltrium-helper.socket

[Service]
User=veiltrium-panel
Group=veiltrium-panel
ExecStart=${PANEL_BIN} serve --listen 127.0.0.1:${PANEL_PORT} --helper ${HELPER_SOCK} --auth ${PANEL_AUTH}${PANEL_HOST_ARG}
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
UMask=0077
LimitCORE=0
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
        if [[ "$(cat /etc/systemd/system/veiltrium-helper.socket /etc/systemd/system/veiltrium-helper@.service \
                /etc/systemd/system/veiltrium-panel.service | sha256sum)" != "${PANEL_UNITS_BEFORE}" ]]; then
            systemctl daemon-reload
            RESTART_PANEL=1
        fi
        if [[ ! -s "${PANEL_AUTH}" ]]; then
            panel_new_password "${PUBLIC_IP}"
            CHANGES+=("panel: installed; its password is in ${PANEL_FILE}")
        else
            panel_file_refresh "${PUBLIC_IP}"
        fi
        chown root:veiltrium-panel "${PANEL_ETC}" "${PANEL_AUTH}"
        chmod 750 "${PANEL_ETC}"; chmod 640 "${PANEL_AUTH}"
        systemctl enable --now veiltrium-helper.socket >/dev/null 2>&1 || true
        systemctl enable veiltrium-panel.service >/dev/null 2>&1 || true
        if (( RESTART_PANEL == 1 )) || ! systemctl is-active --quiet veiltrium-panel.service; then
            systemctl restart veiltrium-helper.socket veiltrium-panel.service || true
        fi
        for _ in $(seq 1 20); do
            if [[ -n "$(ss -Htln "sport = :${PANEL_PORT}" 2>/dev/null | grep -F '127.0.0.1' || true)" ]]; then PANEL_UP=1; break; fi
            sleep 0.5
        done
        if (( PANEL_UP == 1 )) && [[ -S "${HELPER_SOCK}" ]]; then
            ok "Web panel $("${PANEL_BIN}" version 2>/dev/null || echo '?') on 127.0.0.1:${PANEL_PORT} (not reachable from outside; SSH tunnel)"
            if [[ -n "${R_ADMIN_UUID}" ]] && panel_vpn_live; then
                panel_vpn_check
                if [[ "${PV_STATUS}" == "ok" ]]; then
                    ok "The panel is also reachable through VLESS Reality with its own profile (in ${PANEL_FILE}; checked)"
                else
                    warn "The panel's VLESS profile did not reach the panel in a check; the SSH tunnel works as before."
                fi
            fi
            SECURITY_SCORE="$(systemd-analyze security veiltrium-panel.service --no-pager 2>/dev/null | tail -1 | grep -oE '[0-9]+\.[0-9]+ [A-Z_]+' || true)"
            if [[ -n "${SECURITY_SCORE}" ]]; then ok "systemd sandbox score for the panel: ${SECURITY_SCORE}"; fi
        else
            PANEL_UP=0
            journalctl -u veiltrium-panel --no-pager -n 15 || true
            warn "The web panel did not start; the VPN is not affected."
        fi
    elif (( PANEL_SKIPPED == 0 )); then
        info "No web panel release is pinned in this version yet; skipped."
    fi
fi
