# nftables: own table only. $1 = 1 to open the VLESS Reality port.
firewall_text() {
    local reality_on="$1" reality_in="" reality_out="" reality_egress=""
    local scan_rules="" scan_include="" tunnel_drop="" forward="" nat="" feed_sets=""
    if (( AWG_ACTIVE )); then
        tunnel_drop='        iifname "vtawg0" drop'$'\n'
        if [[ "${SCANNER_BLOCK}" == 1 ]]; then
            scan_rules+="        ip saddr @scanners4 udp dport ${AWG_LISTEN} drop"$'\n'
            scan_rules+="        ip6 saddr @scanners6 udp dport ${AWG_LISTEN} drop"$'\n'
        fi
        forward="$(awg_forward_text)"$'\n'
        nat="$(awg_nat_text)"$'\n'
    fi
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
    if (( SUB_AUTO )); then
        # The HTTP-01 exception is never persisted. The HTTPS set stays
        # empty until the service has passed a local, trusted TLS probe.
        feed_sets="$(cat <<EOF
    set acme_http {
        type inet_service
        flags timeout
    }
    set feed_https {
        type inet_service
        include "$SUB_ACME/ports.nft"
    }
EOF
)"$'\n'
        reality_in+='        meta nfproto ipv4 tcp dport @acme_http accept'$'\n'
        reality_in+='        meta nfproto ipv4 tcp dport @feed_https accept'$'\n'
    elif (( SUB_ACTIVE )); then
        reality_in+="        tcp dport ${SUB_PORT} accept  # Veiltrium profile HTTPS"$'\n'
    fi
    if [[ "${SCANNER_BLOCK}" == "1" ]]; then
        # Proxy ports only: SSH stays reachable even if the list ever covers our own network.
        scan_rules+="        # Known scanner networks: the proxy ports stay silent for them (SSH is not affected)"$'\n'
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
    if (( AWG_ACTIVE )); then
        reality_in+="        # AmneziaWG (UDP)"$'\n'"        udp dport ${AWG_LISTEN} accept"$'\n'
    fi
    cat <<EOF
#!/usr/sbin/nft -f
# veiltrium: server firewall.
# Only our own table is recreated; rules of fail2ban and other services are left alone.

table inet veiltrium
delete table inet veiltrium

table inet veiltrium {
${feed_sets}    set ssh_ports {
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

${tunnel_drop}        ct state invalid drop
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
${forward}    }

${nat}    chain output {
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
}

# Only return packets and traffic from the tunnel to a public address on
# the selected uplink can cross the host. Input from the tunnel is dropped
# before conntrack, including traffic to the VPS's own public addresses.
awg_forward_text() {
    cat <<EOF
        ct state invalid drop
        iifname "vtawg0" oifname "vtawg0" drop
        iifname "vtawg0" tcp dport 25 reject
        iifname "vtawg0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } reject
        iifname "vtawg0" ip daddr ${PUBLIC_IP} reject
        iifname "vtawg0" oifname "${AWG_DEV}" ip saddr ${AWG_IPV4} accept
        iifname "${AWG_DEV}" oifname "vtawg0" ip daddr ${AWG_IPV4} ct state { established, related } accept
EOF
    if [[ -n "${AWG_DEV6}" ]]; then
        cat <<EOF
        iifname "vtawg0" ip6 daddr { 2001:db8::/32, 2002::/16 } reject
        iifname "vtawg0" oifname "${AWG_DEV6}" ip6 saddr ${AWG_IPV6} ip6 daddr 2000::/3 accept
        iifname "${AWG_DEV6}" oifname "vtawg0" ip6 daddr ${AWG_IPV6} ct state { established, related } accept
EOF
    else
        printf '        iifname "vtawg0" meta nfproto ipv6 reject\n'
    fi
}

awg_nat_text() {
    cat <<EOF
    chain awg_nat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "vtawg0" oifname "${AWG_DEV}" ip saddr ${AWG_IPV4} masquerade
EOF
    if [[ -n "${AWG_DEV6}" ]]; then
        printf '        iifname "vtawg0" oifname "%s" ip6 saddr %s masquerade\n' "${AWG_DEV6}" "${AWG_IPV6}"
    fi
    printf '    }\n'
}

apply_firewall() {
    local reality_on="$1"
    firewall_text "${reality_on}" > /etc/nftables.conf.vt-new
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
    if (( SUB_ACTIVE && ! SUB_AUTO )); then OPEN_PORTS+=", ${SUB_PORT}/TCP (subscriptions)"; fi
    if (( AWG_ACTIVE )); then OPEN_PORTS+=", ${AWG_LISTEN}/UDP (AmneziaWG)"; fi
}
