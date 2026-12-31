# =============================================================================
step 11 "TrustTunnel"
TT_URL=""; T_USER=""; T_SNI=""
TT_OK=0
TT_VPS_H2="off"; TT_VPS_H3="off"
if [[ "${TT_ENABLE}" == "1" ]]; then
    load_tt_state
    # An existing endpoint is changed as a transaction, like Hysteria.
    TT_TXN=0
    if (( IMPORT_FRESH == 0 )) && [[ -e "${TT_DIR}/vpn.toml" || -e "${TT_DIR}/cert.pem" ]]; then
        txn_begin trusttunnel trusttunnel.service "${TT_DIR}/cert.pem" "${TT_DIR}/key.pem" "${TT_DIR}/vpn.toml" \
            "${TT_DIR}/hosts.toml" "${TT_DIR}/credentials.toml" "${TT_STATE}"
        TT_TXN=1
    fi
    # State before any change (the certificate below may be regenerated for the same name).
    TT_SUM_BEFORE="$(cat "${TT_DIR}/vpn.toml" "${TT_DIR}/hosts.toml" "${TT_DIR}/credentials.toml" "${TT_DIR}/cert.pem" "${TT_DIR}/key.pem" 2>/dev/null | sha256sum || true)"
    if [[ -z "${T_USER}" || -z "${T_PASS}" ]]; then
        T_USER="u$(openssl rand -hex 4)"
        T_PASS="$(openssl rand -hex 24)"
        T_SNI=""
    else
        ok "TrustTunnel credentials kept from the previous run (new ones: VT_RECONFIGURE=1)"
    fi
    # TrustTunnel's TLS identity is its own too: kept between runs, never copied from
    # Reality; a new node (or TT_SNI=auto) gets a name of its own.
    if [[ "${TT_SNI}" == "auto" || ( -z "${TT_SNI}" && -z "${T_SNI}" ) ]]; then
        TT_SNI="$(pick_independent_sni "${R_SITE}" "${HY2_SNI}")"
        info "TrustTunnel hostname: ${TT_SNI} (chosen separately from the Reality site)"
    elif [[ -z "${TT_SNI}" ]]; then
        TT_SNI="${T_SNI}"
    fi
    if [[ -n "${R_SITE}" && "${TT_SNI}" == "${R_SITE}" ]]; then
        info "Note: TrustTunnel uses the same name as Reality (${R_SITE}); a separate one: TT_SNI=auto (new certificate, same credentials)."
    fi
    if [[ "${T_SNI}" != "${TT_SNI}" || \
          "$(openssl x509 -in "${TT_DIR}/cert.pem" -noout -checkhost "${TT_SNI}" 2>/dev/null || true)" != *"does match"* ]]; then
        if [[ -n "${T_SNI}" ]]; then
            warn "TrustTunnel hostname changes: ${T_SNI} -> ${TT_SNI}. Same credentials, new certificate: update the link on your clients."
            CHANGES+=("trusttunnel: hostname ${T_SNI} -> ${TT_SNI}, new certificate (credentials unchanged)")
            LINKS_CHANGED+=("trusttunnel: new tt:// link (hostname and embedded certificate)")
        fi
        # TrustTunnel clients trust the embedded certificate as its own root: it must be
        # allowed to sign certificates (keyCertSign), otherwise strict TLS libraries
        # reject it with "unable to get local issuer certificate".
        openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -keyout "${TT_DIR}/key.pem.new" -out "${TT_DIR}/cert.pem.new" -days 3650 -subj "/CN=${TT_SNI}" \
            -addext "subjectAltName=DNS:${TT_SNI}" -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,digitalSignature,keyCertSign" -addext "extendedKeyUsage=serverAuth" \
            >/dev/null 2>&1 || die "could not create the TrustTunnel certificate."
        mv -f "${TT_DIR}/key.pem.new" "${TT_DIR}/key.pem"
        mv -f "${TT_DIR}/cert.pem.new" "${TT_DIR}/cert.pem"
    fi
    T_SNI="${TT_SNI}"
    chown root:trusttunnel "${TT_DIR}/key.pem" "${TT_DIR}/cert.pem"
    chmod 640 "${TT_DIR}/key.pem"
    chmod 644 "${TT_DIR}/cert.pem"
    T_STATS_PORT="$(stats_port_pick "${T_STATS_PORT}" trusttunnel_end "${TT_PORT}" "${HY2_PORT}" "${REALITY_PORT}" "${PANEL_PORT}" "${R_STATS_PORT}" "${H_STATS_PORT}")"
    TT_IPV6="${T_IPV6:-}"
    if [[ "${TT_IPV6}" != "true" && "${TT_IPV6}" != "false" ]]; then
        TT_IPV6=false
        if ip -6 route get 2001:4860:4860::8888 >/dev/null 2>&1; then TT_IPV6=true; fi
    fi

    install -m 640 -o root -g trusttunnel /dev/null "${TT_DIR}/vpn.toml.new"
    cat > "${TT_DIR}/vpn.toml.new" <<EOF
# veiltrium: TrustTunnel endpoint
listen_address = "0.0.0.0:${TT_PORT}"
ipv6_available = ${TT_IPV6}
allow_private_network_connections = false
tls_handshake_timeout_secs = 10
client_listener_timeout_secs = 600
connection_establishment_timeout_secs = 30
tcp_connections_timeout_secs = 604800
udp_connections_timeout_secs = 300
credentials_file = "${TT_DIR}/credentials.toml"

[listen_protocols]

[listen_protocols.http1]
upload_buffer_size = 32768

[listen_protocols.http2]
initial_connection_window_size = 8388608
initial_stream_window_size = 131072
max_concurrent_streams = 1000
max_frame_size = 16384
header_table_size = 65536

[listen_protocols.quic]
recv_udp_payload_size = 1350
send_udp_payload_size = 1350
initial_max_data = 104857600
initial_max_stream_data_bidi_local = 1048576
initial_max_stream_data_bidi_remote = 1048576
initial_max_stream_data_uni = 1048576
initial_max_streams_bidi = 4096
initial_max_streams_uni = 4096
max_connection_window = 25165824
max_stream_window = 16777216
disable_active_migration = true
enable_early_data = true
message_queue_capacity = 4096

[forward_protocol]
direct = {}
EOF
    if [[ -n "${T_STATS_PORT}" ]]; then
        # per-user counters (TrustTunnel v1.1.0: /clients with per_client_metrics), loopback only
        printf '\n[metrics]\naddress = "127.0.0.1:%s"\nper_client_metrics = true\n' "${T_STATS_PORT}" >> "${TT_DIR}/vpn.toml.new"
    fi
    mv -f "${TT_DIR}/vpn.toml.new" "${TT_DIR}/vpn.toml"
    install -m 640 -o root -g trusttunnel /dev/null "${TT_DIR}/hosts.toml.new"
    cat > "${TT_DIR}/hosts.toml.new" <<EOF
# veiltrium: TrustTunnel TLS host (self-signed, embedded in the client link)
[[main_hosts]]
hostname = "${T_SNI}"
cert_chain_path = "${TT_DIR}/cert.pem"
private_key_path = "${TT_DIR}/key.pem"
EOF
    mv -f "${TT_DIR}/hosts.toml.new" "${TT_DIR}/hosts.toml"
    install -m 640 -o root -g trusttunnel /dev/null "${TT_DIR}/credentials.toml.new"
    tt_credentials_toml "${TT_DIR}/credentials.toml.new"
    mv -f "${TT_DIR}/credentials.toml.new" "${TT_DIR}/credentials.toml"
    install -m 600 /dev/null "${TT_STATE}.new"
    printf 'T_USER=%q\nT_PASS=%q\nT_SNI=%q\nT_IPV6=%q\n' "${T_USER}" "${T_PASS}" "${T_SNI}" "${TT_IPV6}" > "${TT_STATE}.new"
    if [[ -n "${T_STATS_PORT}" ]]; then printf 'T_STATS_PORT=%q\n' "${T_STATS_PORT}" >> "${TT_STATE}.new"; fi
    mv -f "${TT_STATE}.new" "${TT_STATE}"
    TT_SUM_AFTER="$(cat "${TT_DIR}/vpn.toml" "${TT_DIR}/hosts.toml" "${TT_DIR}/credentials.toml" "${TT_DIR}/cert.pem" "${TT_DIR}/key.pem" | sha256sum)"

    systemctl enable trusttunnel.service >/dev/null 2>&1
    TT_RESTARTED=0
    if [[ "${TT_SUM_BEFORE}" != "${TT_SUM_AFTER}" ]] || (( RESTART_TT == 1 )) || ! systemctl is-active --quiet trusttunnel.service; then
        systemctl restart trusttunnel.service || true
        TT_RESTARTED=1
    fi
    TT_UP=0
    if wait_listening -Htlpn "${TT_PORT}" trusttunnel_end && wait_listening -Hulpn "${TT_PORT}" trusttunnel_end; then
        TT_UP=1
        # changed settings: the endpoint must present exactly its (new) certificate
        if (( TT_TXN == 1 && TT_RESTARTED == 1 )) && [[ "${TT_SUM_BEFORE}" != "${TT_SUM_AFTER}" ]]; then
            tt_checks
            if [[ "${TT_VPS_H2}" != "ok" ]]; then TT_UP=0; fi
        fi
    fi
    if (( TT_TXN == 1 )) && [[ "${TT_SUM_BEFORE}" == "${TT_SUM_AFTER}" ]]; then
        firewall_checkpoint
        txn_commit trusttunnel      # unchanged files: nothing to roll back
    elif (( TT_TXN == 1 )); then
        if (( TT_UP == 1 )); then
            firewall_checkpoint
            txn_commit trusttunnel
        else
            journalctl -u trusttunnel --no-pager -n 20 || true
            txn_restore trusttunnel
            firewall_restore_trusttunnel
            load_tt_state
            ROLLBACKS+=("trusttunnel: the new settings did not work; the previous settings were restored")
            warn "The new TrustTunnel settings did not work; the previous settings were restored."
            # The old link is valid even if the restored service is still starting.
            TT_URL="$(grep -m1 '^tt://' "${CLIENT_FILE}" 2>/dev/null || true)"
            if wait_listening -Htlpn "${TT_PORT}" trusttunnel_end; then TT_UP=1; fi
        fi
    fi
    if (( TT_UP == 1 )); then
        TT_OK=1
        # The endpoint itself builds the client link (tt://, the self-signed certificate is embedded).
        TT_URL="$(tt_export_link "${T_USER}")"
        if [[ -z "${TT_URL}" && "${TT_SUM_BEFORE}" == "${TT_SUM_AFTER}" ]]; then
            TT_URL="$(grep -m1 '^tt://' "${CLIENT_FILE}" 2>/dev/null || true)"   # unchanged endpoint: same link
        fi
        if [[ -n "${TT_URL}" ]]; then
            ok "TrustTunnel: port ${TT_PORT}/TCP+UDP, hostname ${T_SNI}"
        else
            warn "TrustTunnel runs, but the client link could not be exported:"
            sed 's/^/      /' "${TMPD}/tt-link.err" | tail -5
        fi
    else
        journalctl -u trusttunnel --no-pager -n 20 || true
        warn "The trusttunnel service did not start; continuing without it."
    fi
else
    info "TrustTunnel is off (TT_ENABLE=0)"
fi
