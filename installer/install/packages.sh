# =============================================================================
step 2 "System upgrade and packages"
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE="${NEEDRESTART_MODE:-a}"
# needrestart must not restart the proxies after library updates (that drops every
# client connection); they pick up new libraries at the next (nightly) reboot.
install -d -m 755 /etc/needrestart/conf.d
cat > /etc/needrestart/conf.d/50-veiltrium.conf <<'EOF'
# veiltrium: do not restart the proxies automatically (clients would drop)
$nrconf{override_rc}->{qr(^(hysteria-server|xray|trusttunnel|veiltrium-awg)\.service$)} = 0;
EOF
audit_setup
APT_GET=(apt-get -q -o DPkg::Lock::Timeout=900
         -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
# DPkg::Lock::Timeout waits for the dpkg locks only, not for the archives/lists locks that a
# running unattended-upgrades or apt-daily holds: retry while such a process is there.
apt_run() {
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if "${APT_GET[@]}" "$@"; then return 0; fi
        pgrep -x 'apt-get|apt|dpkg|unattended-upgr' >/dev/null 2>&1 || return 1
        warn "apt is busy with another process (attempt ${i}), retrying in 30 s..."
        sleep 30
    done
    return 1
}
# If a previous run was cut off in the middle of package installation, finish it.
dpkg --force-confdef --force-confold --configure -a </dev/null || true
apt_updated=0
for attempt in 1 2 3 4 5 6; do
    if "${APT_GET[@]}" update; then apt_updated=1; break; fi
    warn "Package lists did not update (attempt ${attempt}), retrying in 15 s..."
    sleep 15
done
(( apt_updated == 1 )) || die "could not update package lists (check the server's internet connection)."
apt_run -y full-upgrade || die "the system upgrade (apt-get full-upgrade) failed; see ${LOG_FILE}."
apt_run -y install curl ca-certificates openssl nftables unattended-upgrades iproute2 util-linux unzip jq qrencode \
    || die "could not install the required packages; see ${LOG_FILE}."
if apt_run -y install fail2ban python3-systemd; then
    HAVE_FAIL2BAN=1
else
    HAVE_FAIL2BAN=0
    warn "fail2ban did not install (universe repository missing?); SSH is still protected by nftables and OpenSSH."
fi
"${APT_GET[@]}" -y autoremove --purge
ok "System upgraded"

# =============================================================================
step 3 "Automatic security updates"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
cat > /etc/apt/apt.conf.d/52veiltrium-unattended-upgrades <<EOF
// veiltrium: security updates install automatically;
// if needed, the server reboots at night at ${AUTO_REBOOT_TIME} (server time).
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "${AUTO_REBOOT_TIME}";
EOF
systemctl enable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
ok "Enabled; reboot when needed at ${AUTO_REBOOT_TIME} server time ($(date +%Z))"
if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" == "yes" ]]; then
    ok "Clock is synchronized (NTP)"
else
    warn "Clock is not synchronized yet; check later with: timedatectl"
fi
