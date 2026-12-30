# ---- Periodic check from Russia (every 6 hours, with GLOBALPING on) -----------
# Runs the installed copy of this script (the same one the panel helper uses).
install -d -m 755 "${PANEL_LIB}"
if ! cmp -s "${SCRIPT_PATH}" "${PANEL_LIB}/veiltrium.sh"; then
    install -m 755 "${SCRIPT_PATH}" "${PANEL_LIB}/veiltrium.sh.new"
    mv -f "${PANEL_LIB}/veiltrium.sh.new" "${PANEL_LIB}/veiltrium.sh"
fi
write_cli_wrapper   # /usr/local/bin/veiltrium
# Keep running timers intact if their units did not change.
install_timer() {
    local name="$1" enabled="$2" u verb=start unit="/etc/systemd/system/veiltrium-$1"
    for u in service timer; do
        if ! cmp -s "${TMPD}/${name}.${u}" "${unit}.${u}"; then
            install -m 644 "${TMPD}/${name}.${u}" "${unit}.${u}"
            verb=restart
        fi
    done
    if [[ "${verb}" == restart ]]; then systemctl daemon-reload; fi
    if [[ "${enabled}" == 1 ]]; then
        systemctl enable "veiltrium-${name}.timer" >/dev/null 2>&1 || true
        systemctl "${verb}" "veiltrium-${name}.timer" >/dev/null 2>&1 || warn "Could not start the ${name} timer."
    else
        systemctl disable --now "veiltrium-${name}.timer" >/dev/null 2>&1 || true
    fi
}

cat > "${TMPD}/russia-check.service" <<EOF
# veiltrium: periodic check from Russian networks
[Unit]
Description=Check from Russian networks that the server answers (Veiltrium)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash ${PANEL_LIB}/veiltrium.sh --check-russia
EOF
cat > "${TMPD}/russia-check.timer" <<'EOF'
# veiltrium: periodic check from Russian networks
[Unit]
Description=Check from Russian networks every 6 hours (Veiltrium)

[Timer]
OnBootSec=20min
OnUnitActiveSec=6h
RandomizedDelaySec=30min
Persistent=false

[Install]
WantedBy=timers.target
EOF
install_timer russia-check "${GLOBALPING}"
if [[ "${GLOBALPING}" == 1 ]]; then
    info "The check from Russia repeats every 6 hours (GLOBALPING=0 turns it off)"
fi

# ---- Alerts: the watch timer exists only while a channel is set -----------------
alert_save
cat > "${TMPD}/watch.service" <<EOF
# veiltrium: service watch for alerts
[Unit]
Description=Check proxy services and standby snapshots (Veiltrium)

[Service]
Type=oneshot
ExecStart=/bin/bash ${PANEL_LIB}/veiltrium.sh --watch
EOF
cat > "${TMPD}/watch.timer" <<'EOF'
# veiltrium: service watch for alerts
[Unit]
Description=Check services and standby snapshots every 5 minutes (Veiltrium)

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
AccuracySec=30s
Persistent=false

[Install]
WantedBy=timers.target
EOF
install_timer watch "${A_ENABLED}"
if [[ "${A_ENABLED}" == 1 ]]; then
    info "Alerts on: $(alert_describe); services are checked every 5 minutes (test: bash $0 --test-alert)"
fi

# ---- Traffic counters: read every 5 minutes (the installed copy, its own lock) ------
cat > "${TMPD}/traffic.service" <<EOF
# veiltrium: read the per-client traffic counters of the proxies
[Unit]
Description=Read the traffic counters of the proxies (Veiltrium)
After=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart=/bin/bash ${PANEL_LIB}/veiltrium.sh --collect-traffic
EOF
cat > "${TMPD}/traffic.timer" <<'EOF'
# veiltrium: read the per-client traffic counters of the proxies
[Unit]
Description=Read the traffic counters every 5 minutes (Veiltrium)

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=30s
Persistent=false

[Install]
WantedBy=timers.target
EOF
install_timer traffic 1
info "Traffic per client is counted (read every 5 minutes): bash $0 --traffic"
