# =============================================================================
step 4 "Kernel: hardening and QUIC buffers"
SYSCTL_FILE="/etc/sysctl.d/99-zz-veiltrium-hardening.conf"
cat > "${SYSCTL_FILE}" <<'EOF'
# veiltrium
# --- network: protection against route spoofing and junk packets ---
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
# --- kernel: less information for an attacker ---
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_fifos = 2
fs.protected_regular = 2
# --- Hysteria/QUIC: UDP buffers as recommended by the Hysteria developers ---
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
# --- TCP to websites: modern queue management ---
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
echo tcp_bbr > /etc/modules-load.d/veiltrium-bbr.conf
modprobe tcp_bbr 2>/dev/null || true
sysctl -q --system >/dev/null 2>&1 || true
# Our file goes last: otherwise a file applied later overrides the values.
sysctl -q -p "${SYSCTL_FILE}" >/dev/null 2>&1 || warn "some kernel settings were not applied (see sysctl -p ${SYSCTL_FILE})"
if [[ "$(sysctl -n net.core.rmem_max)" == "16777216" ]]; then
    ok "Kernel settings applied"
else
    warn "net.core.rmem_max was not applied"
fi

# Crash dumps may contain passwords: disable the crash reporter.
if systemctl cat apport.service >/dev/null 2>&1; then
    systemctl disable --now apport.service >/dev/null 2>&1 || true
fi
if [[ -f /etc/default/apport ]]; then sed -i 's/^enabled=1/enabled=0/' /etc/default/apport; fi
install -d -m 755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/50-veiltrium.conf.new <<'EOF'
[Journal]
SystemMaxUse=200M
MaxRetentionSec=1month
EOF
if cmp -s /etc/systemd/journald.conf.d/50-veiltrium.conf.new /etc/systemd/journald.conf.d/50-veiltrium.conf; then
    rm -f /etc/systemd/journald.conf.d/50-veiltrium.conf.new
else
    mv -f /etc/systemd/journald.conf.d/50-veiltrium.conf.new /etc/systemd/journald.conf.d/50-veiltrium.conf
    systemctl restart systemd-journald
fi
ok "Crash dumps disabled, journal limited to 200 MB / 1 month"

# =============================================================================
step 5 "SSH hardening (password login is kept)"
if command -v sshd >/dev/null 2>&1; then
    install -d -m 755 /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/00-veiltrium-hardening.conf <<'EOF'
# veiltrium: SSH hardening.
# Login methods (password, root) are NOT changed, as the server owner requested.
# MaxAuthTries stays at the OpenSSH default: an ssh-agent offering several keys
# uses up tries before the password prompt; brute force is handled by fail2ban.
MaxAuthTries 6
LoginGraceTime 30
MaxStartups 10:30:60
PermitEmptyPasswords no
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE
EOF
    # sshd -t needs its privilege separation directory; with socket activation (Ubuntu 26.04)
    # it is missing while no sshd process runs, e.g. right after openssh-server was upgraded.
    [[ -d /run/sshd ]] || install -d -m 755 /run/sshd
    if sshd -t; then
        systemctl reload ssh.service >/dev/null 2>&1 || true
        SSH_PASSWORD_AUTH="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2}')"
        SSH_ROOT_LOGIN="$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2}')"
        ok "Applied. Password login: ${SSH_PASSWORD_AUTH:-?}, root login: ${SSH_ROOT_LOGIN:-?} (unchanged)"
        PSP="$(sshd -T 2>/dev/null | awk '$1=="persourcepenalties"{print $2}' || true)"
        if [[ -n "${PSP}" && "${PSP}" != "no" ]]; then
            HAVE_PSP=1
            ok "OpenSSH built-in brute-force protection (PerSourcePenalties) is on"
        fi
    else
        rm -f /etc/ssh/sshd_config.d/00-veiltrium-hardening.conf
        warn "sshd rejected the settings; rolled back, SSH works as before."
    fi
else
    warn "OpenSSH not found; step skipped."
fi
