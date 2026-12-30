# =============================================================================
step 7 "Fail2ban"
if (( HAVE_FAIL2BAN == 1 )); then
    cat > /etc/fail2ban/jail.d/veiltrium-sshd.local.new <<EOF
# veiltrium
[DEFAULT]
backend = systemd
banaction = nftables-multiport
banaction_allports = nftables-allports
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.0/8 ::1

[sshd]
enabled = true
mode = aggressive
port = ${SSH_SET}
EOF
    systemctl enable fail2ban.service >/dev/null 2>&1 || true
    if cmp -s /etc/fail2ban/jail.d/veiltrium-sshd.local.new /etc/fail2ban/jail.d/veiltrium-sshd.local \
            && systemctl is-active --quiet fail2ban.service; then
        rm -f /etc/fail2ban/jail.d/veiltrium-sshd.local.new
    else
        mv -f /etc/fail2ban/jail.d/veiltrium-sshd.local.new /etc/fail2ban/jail.d/veiltrium-sshd.local
        systemctl restart fail2ban.service || warn "fail2ban did not restart"
    fi
    for _ in $(seq 1 30); do fail2ban-client ping >/dev/null 2>&1 && break; sleep 1; done
    if fail2ban-client status sshd >/dev/null 2>&1; then
        ok "Running: 5 failed logins in 10 minutes means a 1-hour ban, longer for repeat offenders (up to a week)"
    else
        warn "fail2ban did not start SSH protection; see: journalctl -u fail2ban"
    fi
else
    warn "Skipped (fail2ban is not installed)."
fi
