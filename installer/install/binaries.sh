# =============================================================================
step 8 "Hysteria ${HY2_VERSION} and Xray ${XRAY_VERSION} (pinned, SHA-256 verified)"
# A service restarts only when its binary, unit, config or certificate changed
# (or it is not running): a re-run does not drop the clients' connections.
# A restart resets the proxies' traffic counters: take them now, before anything changes.
traffic_collect
RESTART_HY2=0; RESTART_XRAY=0; RESTART_TT=0
unit_sum() { sha256sum "/etc/systemd/system/$1.service" 2>/dev/null | cut -c1-64 || true; }
UNIT_HY2_BEFORE="$(unit_sum hysteria-server)"
UNIT_XRAY_BEFORE="$(unit_sum xray)"
UNIT_TT_BEFORE="$(unit_sum trusttunnel)"
CURRENT_HY2="$("${HY2_BIN}" version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
if [[ "${CURRENT_HY2}" != "${HY2_VERSION}" ]]; then
    fetch "https://github.com/HyNetworks/hysteria/releases/download/app/${HY2_VERSION}/hysteria-linux-${ARCH}" "${TMPD}/hysteria"
    sha_ok "${TMPD}/hysteria" "${HY2_SHA256}" || die "Hysteria checksum mismatch; installation stopped."
    install -m 755 "${TMPD}/hysteria" "${HY2_BIN}.new" && sync && mv -f "${HY2_BIN}.new" "${HY2_BIN}"
    ok "Hysteria ${HY2_VERSION} installed"; RESTART_HY2=1
else
    ok "Hysteria ${HY2_VERSION} is already installed"
fi

SANDBOX="$(cat <<'EOF'
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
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
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
UMask=0077
LimitCORE=0
LimitNOFILE=1048576
Restart=on-failure
RestartSec=3
EOF
)"
cat > /etc/systemd/system/hysteria-server.service <<EOF
# veiltrium: Hysteria 2 in a systemd sandbox
[Unit]
Description=Hysteria 2 server (Veiltrium)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
User=hysteria
Group=hysteria
WorkingDirectory=/var/lib/hysteria
ReadWritePaths=/var/lib/hysteria
Environment=HYSTERIA_LOG_LEVEL=info
Environment=HYSTERIA_DISABLE_UPDATE_CHECK=true
ExecStart=${HY2_BIN} server --config ${HY2_CONFIG}
${SANDBOX}

[Install]
WantedBy=multi-user.target
EOF

if [[ "${REALITY_ENABLE}" == "1" ]]; then
    CURRENT_XRAY="$("${XRAY_BIN}" version 2>/dev/null | awk 'NR==1{print "v"$2}' || true)"
    if [[ "${CURRENT_XRAY}" != "${XRAY_VERSION}" ]]; then
        fetch "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ZIP}" "${TMPD}/xray.zip"
        sha_ok "${TMPD}/xray.zip" "${XRAY_SHA256}" || die "Xray checksum mismatch; installation stopped."
        unzip -oq "${TMPD}/xray.zip" xray -d "${TMPD}/xray"
        install -m 755 "${TMPD}/xray/xray" "${XRAY_BIN}.new" && sync && mv -f "${XRAY_BIN}.new" "${XRAY_BIN}"
        ok "Xray ${XRAY_VERSION} installed"; RESTART_XRAY=1
    else
        ok "Xray ${XRAY_VERSION} is already installed"
    fi
    install -d -m 750 -o root -g xray "${XRAY_DIR}"
    cat > /etc/systemd/system/xray.service <<EOF
# veiltrium: VLESS Reality (Xray) in a systemd sandbox
[Unit]
Description=Xray VLESS Reality (Veiltrium)
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
User=xray
Group=xray
ExecStart=${XRAY_BIN} run -c ${XRAY_DIR}/config.json
${SANDBOX}

[Install]
WantedBy=multi-user.target
EOF
fi

if [[ "${TT_ENABLE}" == "1" ]]; then
    CURRENT_TT="$("${TT_BIN}" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    if [[ "v${CURRENT_TT}" != "${TT_VERSION}" ]]; then
        TT_TGZ="trusttunnel-${TT_VERSION}-linux-${TT_ARCH}.tar.gz"
        fetch "https://github.com/TrustTunnel/TrustTunnel/releases/download/${TT_VERSION}/${TT_TGZ}" "${TMPD}/${TT_TGZ}"
        sha_ok "${TMPD}/${TT_TGZ}" "${TT_SHA256}" || die "TrustTunnel checksum mismatch; installation stopped."
        tar -xzf "${TMPD}/${TT_TGZ}" -C "${TMPD}"
        install -m 755 "${TMPD}/trusttunnel-${TT_VERSION}-linux-${TT_ARCH}/trusttunnel_endpoint" "${TT_BIN}.new" \
            && sync && mv -f "${TT_BIN}.new" "${TT_BIN}"
        ok "TrustTunnel ${TT_VERSION} installed"; RESTART_TT=1
    else
        ok "TrustTunnel ${TT_VERSION} is already installed"
    fi
    install -d -m 750 -o root -g trusttunnel "${TT_DIR}"
    cat > /etc/systemd/system/trusttunnel.service <<EOF
# veiltrium: TrustTunnel endpoint in a systemd sandbox
[Unit]
Description=TrustTunnel endpoint (Veiltrium)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
User=trusttunnel
Group=trusttunnel
WorkingDirectory=${TT_DIR}
ExecStart=${TT_BIN} ${TT_DIR}/vpn.toml ${TT_DIR}/hosts.toml
${SANDBOX}

[Install]
WantedBy=multi-user.target
EOF
fi
systemctl daemon-reload
[[ "$(unit_sum hysteria-server)" == "${UNIT_HY2_BEFORE}" ]] || RESTART_HY2=1
[[ "$(unit_sum xray)" == "${UNIT_XRAY_BEFORE}" ]] || RESTART_XRAY=1
[[ "$(unit_sum trusttunnel)" == "${UNIT_TT_BEFORE}" ]] || RESTART_TT=1
ok "Services run as separate users in a systemd sandbox"
