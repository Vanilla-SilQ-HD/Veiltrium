# ---- Optional public HTTPS endpoint. The web panel remains private. ----------
install_feeds() {
    local unit=/etc/systemd/system/veiltrium-feeds.service
    if (( ! SUB_ACTIVE )); then
        if [[ -e "$unit" || -f "$SUB_CONFIG" || "$SUB_DOMAIN" == none ]]; then
            feed_clear
            systemctl disable --now veiltrium-feeds-refresh.timer veiltrium-feeds.service >/dev/null 2>&1 || true
            rm -f -- "$SUB_CONFIG" "$SCANNER_DIR/feeds.sha256" "$unit" \
                /etc/systemd/system/veiltrium-feeds-refresh.{service,timer}
            systemctl daemon-reload
        fi
        return 0
    fi

    if ! getent passwd "$SUB_GROUP" >/dev/null; then
        useradd --system --no-create-home --user-group --home-dir /nonexistent --shell /usr/sbin/nologin "$SUB_GROUP"
    fi
    uninstall_user_ours "$SUB_GROUP" && [[ "$(id -Gn "$SUB_GROUP")" == "$SUB_GROUP" ]] &&
        [[ "$(getent group "$SUB_GROUP" | cut -d: -f4)" == "" ]] || die "Expected a dedicated subscription account and group."
    install -d -m 700 -o root -g root "$SUB_GRANTS"
    install -d -m 750 -o root -g "$SUB_GROUP" "$SUB_DIR"
    if (( SUB_AUTO )); then
        if (( SUB_FIRST && ! IMPORTED )) && [[ "$VT_RECONFIGURE" != 1 && ! -e "$SUB_GRANTS/main" ]]; then
            write_if_changed "$SUB_ACME/first" "main" $'\n'
        fi
        write_if_changed "$SUB_CONFIG" "auto $SUB_PORT $SUB_DOMAIN" $'\n'
    else
        write_if_changed "$SUB_CONFIG" "$SUB_DOMAIN $SUB_PORT $SUB_CERT $SUB_KEY" $'\n'
    fi

    cat > "$TMPD/feeds.service" <<EOF
# veiltrium: read-only subscription service
[Unit]
Description=Veiltrium profile delivery over HTTPS
After=network.target

[Service]
User=$SUB_GROUP
Group=$SUB_GROUP
LoadCredential=cert:$SUB_CERT
LoadCredential=key:$SUB_KEY
ExecStart=$NODE_BIN feed $SUB_DOMAIN $SUB_PORT
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
LimitCORE=0
LimitNOFILE=512
MemoryMax=192M
Environment=GOMEMLIMIT=112MiB

[Install]
WantedBy=multi-user.target
EOF
    if ! cmp -s "$TMPD/feeds.service" "$unit"; then
        install -m 644 "$TMPD/feeds.service" "$unit"
        systemctl daemon-reload
    fi
    cat > "$TMPD/feeds-refresh.service" <<EOF
# veiltrium: subscriptions
[Unit]
Description=Refresh Veiltrium subscriptions and TLS certificate
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=VEILTRIUM_TIMER=1 VEILTRIUM_LOCK_WAIT=10
ExecStart=/bin/bash $PANEL_LIB/veiltrium.sh --refresh-feeds
EOF
    cat > "$TMPD/feeds-refresh.timer" <<'EOF'
# veiltrium: subscriptions
[Unit]
Description=Refresh Veiltrium subscriptions every six hours

[Timer]
OnBootSec=15min
OnUnitActiveSec=6h
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
EOF
    install_timer feeds-refresh 1
    systemctl is-active --quiet veiltrium-feeds-refresh.timer || die "Subscription refresh timer failed."
    feed_refresh_all
    feed_activate
    if (( ! SUB_READY )); then
        warn "VPN setup will continue. Automatic subscriptions are pending, HTTPS port $SUB_PORT is closed."
        return 0
    fi
    if (( SUB_AUTO )); then OPEN_PORTS+=", ${SUB_PORT}/TCP (subscriptions)"; fi
    feed_bootstrap
    info "Subscriptions enabled at $SUB_DOMAIN:$SUB_PORT. Allow TCP $SUB_PORT at your provider."
    if [[ -s "$SUB_GRANTS/main" ]]; then info "Personal link and QR for main: veiltrium subscription main"
    else info "Issue a private link with veiltrium subscribe NAME singbox."; fi
}
install_feeds
