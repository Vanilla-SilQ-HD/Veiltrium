#!/usr/bin/env bash
# Both install and upgrade jobs need the same fresh, disposable Ubuntu host.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
    echo "VPS setup requires a disposable GitHub-hosted runner." >&2
    exit 2
fi

# Replayed persistent APT timers can schedule a reboot in the middle of the
# suite, even after /run/reboot-required has gone. Keep manual upgrades real.
sudo systemctl mask --runtime --now apt-daily.timer apt-daily-upgrade.timer

sudo find /etc/apt -type f \( -name '*.list' -o -name '*.sources' \) \
    -exec sed -i 's|mirror+file:/etc/apt/apt-mirrors.txt|https://archive.ubuntu.com/ubuntu|g' {} +
printf 'https://archive.ubuntu.com/ubuntu\n' | sudo tee /etc/apt/apt-mirrors.txt
python3 -I tests/ci_packages.py update

# Firefox can require the Snap Store. PHP-FPM's postinst can race the systemd
# restart during full-upgrade. Refresh installed FPM packages separately first.
if [[ "$(dpkg-query -W -f='${db:Status-Status}' firefox 2>/dev/null || true)" == installed ]]; then
    sudo apt-get -y remove firefox
fi
fpm="$(dpkg-query -W -f='${db:Status-Status} ${Package}\n' |
    awk '$1 == "installed" && $2 ~ /^php[0-9]+\.[0-9]+-fpm$/ { print $2 }')"
if [[ -n "$fpm" ]]; then
    mapfile -t packages <<< "$fpm"
    sudo apt-get -q -y --only-upgrade install "${packages[@]}"
fi

sudo apt-get -q install -y openssh-server sshpass busybox
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' | sudo tee /etc/ssh/sshd_config.d/50-provider.conf
sudo systemctl enable --now ssh.socket 2>/dev/null || true
sudo systemctl start ssh.service || true
sudo sshd -T | grep -E '^(port|passwordauthentication|permitrootlogin|persourcepenalties) '
test -n "$(ss -Htln 'sport = :22')"
