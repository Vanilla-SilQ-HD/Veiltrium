# nftables: own table only. $1 = 1 to open the VLESS Reality port.
apply_firewall() {
    local reality_on="$1" reality_in="" reality_out="" reality_egress=""
    local scan_rules="" scan_include=""
    if [[ "${reality_on}" == "1" ]]; then
        reality_in="        # VLESS Reality (TCP)"$'\n'"        tcp dport ${REALITY_PORT} accept"$'\n'
        if [[ "${PANEL_ENABLE}" == "1" && "${PANEL_VPN}" == "1" ]]; then
            # the panel through VLESS Reality: only Xray's panel outbound binds this source address
            reality_out="        meta skuid ${XRAY_UID} ip saddr ${PANEL_VPN_SRC} ip daddr 127.0.0.1 tcp dport ${PANEL_PORT} accept"$'\n'
        fi
        reality_out+="        meta skuid ${XRAY_UID} jump proxy_egress"$'\n'
        reality_egress="        tcp sport ${REALITY_PORT} accept"$'\n'
    fi
    if [[ "${TT_ENABLE}" == "1" ]]; then
        reality_in+="        # TrustTunnel (HTTP/2 over TCP, HTTP/3 over UDP)"$'\n'
        reality_in+="        meta l4proto { tcp, udp } th dport ${TT_PORT} accept"$'\n'
        reality_out+="        meta skuid ${TT_UID} jump proxy_egress"$'\n'
        reality_egress+="        meta l4proto { tcp, udp } th sport ${TT_PORT} accept"$'\n'
    fi
    if [[ "${SCANNER_BLOCK}" == "1" ]]; then
        # Proxy ports only: SSH stays reachable even if the list ever covers our own network.
        scan_rules="        # Known scanner networks: the proxy ports stay silent for them (SSH is not affected)"$'\n'
        scan_rules+="        ip saddr @scanners4 udp dport ${HY2_PORT} drop"$'\n'
        scan_rules+="        ip6 saddr @scanners6 udp dport ${HY2_PORT} drop"$'\n'
        if [[ "${reality_on}" == "1" ]]; then
            scan_rules+="        ip saddr @scanners4 tcp dport ${REALITY_PORT} drop"$'\n'
            scan_rules+="        ip6 saddr @scanners6 tcp dport ${REALITY_PORT} drop"$'\n'
        fi
        if [[ "${TT_ENABLE}" == "1" ]]; then
            scan_rules+="        ip saddr @scanners4 meta l4proto { tcp, udp } th dport ${TT_PORT} drop"$'\n'
            scan_rules+="        ip6 saddr @scanners6 meta l4proto { tcp, udp } th dport ${TT_PORT} drop"$'\n'
        fi
        scan_include="include \"${SCANNER_FILE}\""
    fi
    cat > /etc/nftables.conf.vt-new <<EOF
#!/usr/sbin/nft -f
# veiltrium: server firewall.
# Only our own table is recreated; rules of fail2ban and other services are left alone.

table inet veiltrium
delete table inet veiltrium

table inet veiltrium {
    set ssh_ports {
        type inet_service
        elements = { ${SSH_SET} }
    }

    set ssh_flood4 {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 2m
    }

    set ssh_flood6 {
        type ipv6_addr
        size 65535
        flags dynamic,timeout
        timeout 2m
    }

    # Filled from ${SCANNER_FILE} (veiltrium-scanner-block, refreshed weekly)
    set scanners4 {
        type ipv4_addr
        flags interval
        auto-merge
    }

    set scanners6 {
        type ipv6_addr
        flags interval
        auto-merge
    }

    chain input {
        type filter hook input priority filter; policy drop;

        ct state invalid drop
${scan_rules}        ct state { established, related } accept
        iif "lo" accept

        # ICMP: control messages, the network breaks without them (PMTU, IPv6)
        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        icmp type echo-request limit rate 5/second burst 10 packets accept
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        icmpv6 type echo-request limit rate 5/second burst 10 packets accept

        # DHCP: replies from the provider's address server
        udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept

        # SSH: at most 10 new connections per minute from one address
        tcp dport @ssh_ports ct state new add @ssh_flood4 { ip saddr limit rate over 10/minute burst 5 packets } drop
        tcp dport @ssh_ports ct state new add @ssh_flood6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop
        tcp dport @ssh_ports accept

        # Hysteria 2 (QUIC)
        udp dport ${HY2_PORT} accept
${reality_in}    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }

    chain output {
        type filter hook output priority filter; policy accept;
        meta skuid ${HY2_UID} jump proxy_egress
${reality_out}    }

    # Where the Hysteria and Xray services, i.e. proxy clients, may connect:
    # the internet, yes; the server's own addresses and private networks, no.
    chain proxy_egress {
        # Replies on the loopback (the services' own statistics endpoints answer the traffic collector).
        # Only an established connection: a service still cannot open one to the server itself.
        oifname "lo" ct state established accept
        udp sport ${HY2_PORT} accept
${reality_egress}${DNS_RULES}        fib daddr type local reject
        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } reject
        ip6 daddr { ::/127, ::ffff:0:0/96, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8 } reject
        tcp dport 25 reject
    }
}
${scan_include}
EOF
    nft -c -f /etc/nftables.conf.vt-new || die "nftables rejected the rules; the firewall was not changed."
    chmod 700 /etc/nftables.conf.vt-new
    sync
    mv -f /etc/nftables.conf.vt-new /etc/nftables.conf
    systemctl enable nftables.service >/dev/null 2>&1
    # The nftables service applies /etc/nftables.conf (also on every boot).
    if systemctl is-active --quiet nftables.service; then
        systemctl reload nftables.service
    else
        systemctl start nftables.service
    fi
    nft list table inet veiltrium >/dev/null 2>&1 || die "the firewall rules did not load."
    nft delete table inet hy2fw >/dev/null 2>&1 || true      # the table of hy2-secure-install, if any
    OPEN_PORTS="SSH ${SSH_PORTS[*]}/TCP, ${HY2_PORT}/UDP (Hysteria)"
    if [[ "${reality_on}" == "1" ]]; then OPEN_PORTS+=", ${REALITY_PORT}/TCP (VLESS Reality)"; fi
    if [[ "${TT_ENABLE}" == "1" ]]; then OPEN_PORTS+=", ${TT_PORT}/TCP+UDP (TrustTunnel)"; fi
}
