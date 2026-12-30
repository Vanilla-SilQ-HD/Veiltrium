# Scanner blocklist: public lists of Russian state and affiliated networks
# (shadow-netlab/traffic-guard-lists, the source used by rkn-guard). Only the
# proxy ports are closed to them, so the server shows them nothing but SSH.
cat > "${SCANNER_BIN}" <<'EOS'
#!/usr/bin/env bash
# veiltrium: refresh the scanner blocklist (nftables sets scanners4/scanners6).
# A failed download or a list that looks wrong keeps the current list.
set -euo pipefail
umask 077
OUT="/etc/veiltrium/scanners.nft"
BASE="https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public"
read -r -a URLS <<<"${SCANNER_URLS:-${BASE}/government_networks.list ${BASE}/antiscanner.list ${BASE}/skipa.list}"
MIN_ENTRIES=50          # fewer means a broken download
MAX_V4_ADDRS=2000000    # more means the list is not what it claims to be
TMP="$(mktemp -d)"
trap 'rm -rf -- "${TMP}"' EXIT

for url in "${URLS[@]}"; do
    if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 15 --max-time 120 \
            --max-filesize 8000000 "${url}" >> "${TMP}/raw"; then
        echo "veiltrium-scanner-block: could not download ${url}; keeping the current list" >&2
        exit 1
    fi
    echo >> "${TMP}/raw"
done

# IPv4: valid CIDR only, nothing broader than /16, host bits cleared.
awk -F/ '
    { sub(/#.*/, ""); gsub(/[[:space:]]/, "") }
    $0 == "" || $1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { next }
    {
        p = ($2 == "" ? 32 : $2)
        if (p !~ /^[0-9]+$/ || p < 16 || p > 32) next
        split($1, o, ".")
        if (o[1] > 255 || o[2] > 255 || o[3] > 255 || o[4] > 255) next
        n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
        s = 2 ^ (32 - p); n -= n % s
        printf "%d.%d.%d.%d/%d\n", int(n / 16777216), int(n / 65536) % 256, int(n / 256) % 256, n % 256, p
    }' "${TMP}/raw" | sort -u > "${TMP}/v4"
# IPv6: valid CIDR only, nothing broader than /32.
awk -F/ '
    { sub(/#.*/, ""); gsub(/[[:space:]]/, "") }
    $1 ~ /^[0-9a-fA-F:]+$/ && $1 ~ /:/ && $2 ~ /^[0-9]+$/ && $2 >= 32 && $2 <= 128 { print tolower($0) }
' "${TMP}/raw" | sort -u > "${TMP}/v6"

entries=$(( $(wc -l < "${TMP}/v4") + $(wc -l < "${TMP}/v6") ))
v4_addrs="$(awk -F/ '{ s += 2 ^ (32 - $2) } END { printf "%d", s }' "${TMP}/v4")"
if (( entries < MIN_ENTRIES )); then
    echo "veiltrium-scanner-block: only ${entries} networks in the downloaded lists; keeping the current list" >&2
    exit 1
fi
if (( v4_addrs > MAX_V4_ADDRS )); then
    echo "veiltrium-scanner-block: the lists cover ${v4_addrs} IPv4 addresses, more than ${MAX_V4_ADDRS}; keeping the current list" >&2
    exit 1
fi

{
    echo "# veiltrium-scanner-block: ${entries} networks, $(date -u '+%Y-%m-%d %H:%M UTC')"
    if [[ -s "${TMP}/v4" ]]; then
        echo "add element inet veiltrium scanners4 { $(paste -sd, "${TMP}/v4") }"
    fi
    if [[ -s "${TMP}/v6" ]]; then
        echo "add element inet veiltrium scanners6 { $(paste -sd, "${TMP}/v6") }"
    fi
} > "${TMP}/scanners.nft"

# Swap the set contents in one transaction; the file on disk is replaced only if that worked.
printf 'flush set inet veiltrium scanners4\nflush set inet veiltrium scanners6\ninclude "%s"\n' \
    "${TMP}/scanners.nft" > "${TMP}/apply.nft"
if ! nft -f "${TMP}/apply.nft"; then
    echo "veiltrium-scanner-block: nftables rejected the new list; keeping the current list" >&2
    exit 1
fi
install -m 600 "${TMP}/scanners.nft" "${OUT}.new"
mv -f "${OUT}.new" "${OUT}"
echo "veiltrium-scanner-block: ${entries} networks loaded (${v4_addrs} IPv4 addresses)"
EOS
chmod 755 "${SCANNER_BIN}"
cat > /etc/systemd/system/veiltrium-scanner-block.service <<EOF
# veiltrium: refresh the scanner blocklist
[Unit]
Description=Refresh the scanner blocklist (Veiltrium)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${SCANNER_BIN}
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${SCANNER_DIR}
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelModules=true
ProtectKernelLogs=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
EOF
cat > /etc/systemd/system/veiltrium-scanner-block.timer <<'EOF'
# veiltrium: refresh the scanner blocklist weekly
[Unit]
Description=Weekly scanner blocklist refresh (Veiltrium)

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
if [[ "${SCANNER_BLOCK}" == "1" ]]; then
    systemctl enable veiltrium-scanner-block.timer >/dev/null 2>&1
    systemctl start veiltrium-scanner-block.timer >/dev/null 2>&1 || true
    SCANNER_RC=0
    if grep -q '^# veiltrium-scanner-block: [0-9]* networks' "${SCANNER_FILE}" && [[ -n "$(find "${SCANNER_FILE}" -mtime -6 2>/dev/null)" ]]; then
        # a list from the last days is already loaded (with the firewall above)
        printf 'veiltrium-scanner-block: %s (kept; refreshed weekly)\n' "$(head -n 1 "${SCANNER_FILE}" | sed 's/^# veiltrium-scanner-block: //')" > "${TMPD}/scanner.log"
    else
        "${SCANNER_BIN}" > "${TMPD}/scanner.log" 2>&1 || SCANNER_RC=$?
    fi
    SCANNER_MSG="$(tail -n 1 "${TMPD}/scanner.log")"
    if (( SCANNER_RC == 0 )); then
        ok "Scanner networks blocked on the proxy ports: ${SCANNER_MSG#veiltrium-scanner-block: }; refreshed weekly"
    else
        warn "${SCANNER_MSG#veiltrium-scanner-block: }"
        warn "The scanner blocklist will be retried by the weekly timer."
    fi
else
    systemctl disable --now veiltrium-scanner-block.timer >/dev/null 2>&1 || true
    info "Scanner blocklist is off (SCANNER_BLOCK=0)"
fi
