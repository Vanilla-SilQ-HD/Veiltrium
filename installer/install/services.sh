# =============================================================================
step 6 "Service users and nftables firewall"
if ! id -u hysteria >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/hysteria --create-home --shell /usr/sbin/nologin hysteria
fi
install -d -m 750 -o hysteria -g hysteria /var/lib/hysteria
HY2_UID="$(id -u hysteria)"
XRAY_UID=""
if [[ "${REALITY_ENABLE}" == "1" ]]; then
    if ! id -u xray >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin xray
    fi
    XRAY_UID="$(id -u xray)"
elif systemctl cat xray.service >/dev/null 2>&1; then
    # Stop Xray before its firewall rules disappear.
    systemctl disable --now xray.service >/dev/null 2>&1 || true
    warn "VLESS Reality is off (REALITY_ENABLE=0); the xray service was stopped."
fi
TT_UID=""
if [[ "${TT_ENABLE}" == "1" ]]; then
    if ! id -u trusttunnel >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin trusttunnel
    fi
    TT_UID="$(id -u trusttunnel)"
elif systemctl cat trusttunnel.service >/dev/null 2>&1; then
    # Stop TrustTunnel before its firewall rules disappear.
    systemctl disable --now trusttunnel.service >/dev/null 2>&1 || true
    warn "TrustTunnel is off (TT_ENABLE=0); the trusttunnel service was stopped."
fi

mapfile -t DNS4 < <(awk '$1=="nameserver" && $2 ~ /^[0-9.]+$/ {print $2}' /etc/resolv.conf 2>/dev/null | sort -u || true)
mapfile -t DNS6 < <(awk '$1=="nameserver" && $2 ~ /:/ {sub(/%.*/, "", $2); print $2}' /etc/resolv.conf 2>/dev/null | sort -u || true)
DNS_RULES=""
if (( ${#DNS4[@]} )); then
    DNS_RULES+="        ip daddr { $(IFS=,; echo "${DNS4[*]}") } meta l4proto { tcp, udp } th dport 53 accept"$'\n'
fi
if (( ${#DNS6[@]} )); then
    DNS_RULES+="        ip6 daddr { $(IFS=,; echo "${DNS6[*]}") } meta l4proto { tcp, udp } th dport 53 accept"$'\n'
fi
SSH_SET="$(IFS=,; echo "${SSH_PORTS[*]}")"
if [[ -z "${PUBLIC_IP}" ]]; then
    PUBLIC_IP="$(detect_public_ip)"
    [[ -n "${PUBLIC_IP}" ]] || die "could not detect the server's public IPv4; set it manually: PUBLIC_IP=x.x.x.x bash $0"
    is_public_ipv4 "${PUBLIC_IP}" || warn "The server has no public IPv4 of its own (${PUBLIC_IP}); if it is behind NAT, set PUBLIC_IP."
fi
prepare_node
if (( SUB_AUTO )); then
    feed_prepare_auto
elif (( SUB_ACTIVE )); then
    feed_check_tls "$NODE_TOOL"
fi
if (( FEED_MOVE )); then feed_clear; fi
prepare_awg
start_ru_routes

if [[ -f /etc/nftables.conf && ! -f /etc/nftables.conf.orig-veiltrium ]] && ! grep -qE 'veiltrium|hy2-secure-install' /etc/nftables.conf; then
    cp -p /etc/nftables.conf /etc/nftables.conf.orig-veiltrium
fi
# The firewall includes the scanner list: it must exist (possibly empty) before the rules load.
install -d -m 700 "${SCANNER_DIR}"
if [[ ! -f "${SCANNER_FILE}" ]]; then
    printf '# veiltrium-scanner-block: no list downloaded yet\n' > "${SCANNER_FILE}"
    chmod 600 "${SCANNER_FILE}"
fi
if (( NODE_EXISTED == 1 )); then
    txn_begin firewall nftables.service /etc/nftables.conf
    FW_TXN=1
fi
apply_firewall "${REALITY_ENABLE}"
# UFW goes off only once our rules are loaded: the server is never left unfiltered.
if command -v ufw >/dev/null 2>&1 && [[ "$(ufw status 2>/dev/null || true)" == *"Status: active"* ]]; then
    ufw --force disable >/dev/null 2>&1 || true
    warn "UFW was enabled; turned it off, nftables does its job now."
fi
systemctl disable ufw.service >/dev/null 2>&1 || true
ok "Open from outside only: ${OPEN_PORTS}; IPv4 and IPv6"
ok "The proxies cannot reach the server's own addresses, private networks or port 25"
