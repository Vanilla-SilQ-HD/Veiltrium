# ---- Hysteria and TrustTunnel checks (shared by the install and --diagnose) -
# A real Hysteria client with certificate pinning. Sets HY2_E2E (0 ok), PROXY_LOCAL_RC.
hy2_client_test() {   # $1 = SNI, $2 = pinSHA256 (hex), $3 = auth string (default: the main client)
    local sport
    sport="$(free_port)"
    install -m 600 /dev/null "${TMPD}/client.yaml"
    cat > "${TMPD}/client.yaml" <<EOF
server: 127.0.0.1:${HY2_PORT}
auth: $(yaml_sq "${3:-${HY2_AUTH_MAIN}}")
tls:
  sni: $1
  insecure: true
  pinSHA256: $2
socks5:
  listen: 127.0.0.1:${sport}
EOF
    HYSTERIA_DISABLE_UPDATE_CHECK=true setpriv --pdeathsig KILL -- "${HY2_BIN}" client -c "${TMPD}/client.yaml" >"${TMPD}/client.log" 2>&1 7>&- 9>&- &
    CLIENT_PID=$!
    wait_tcp_port "${sport}" || true
    HY2_E2E=0
    tunnel_probe "${sport}" 1
    (( TP_OK == 1 )) || HY2_E2E=1
    PROXY_LOCAL_RC=0
    curl -s -o /dev/null --max-time 8 --socks5-hostname "127.0.0.1:${sport}" \
        "http://127.0.0.1:${SSH_PORTS[0]}/" || PROXY_LOCAL_RC=$?
    stop_pid "${CLIENT_PID}"; CLIENT_PID=""
    rm -f "${TMPD}/client.yaml"
    return 0
}

# TrustTunnel must present exactly its pinned certificate: over TCP (HTTP/2) and,
# where OpenSSL can speak QUIC (3.5+, Ubuntu 26.04), over UDP (HTTP/3).
# Sets TT_VPS_H2 and TT_VPS_H3 (ok|fail|untested).
tt_checks() {
    local own peer
    TT_VPS_H2="fail"; TT_VPS_H3="untested"
    own="$(openssl x509 -in "${TT_DIR}/cert.pem" -noout -fingerprint -sha256 2>/dev/null || true)"
    peer="$(timeout 20 openssl s_client -connect "127.0.0.1:${TT_PORT}" -servername "${T_SNI}" -alpn h2 \
        </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
    if [[ -n "${peer}" && "${peer}" == "${own}" ]]; then TT_VPS_H2="ok"; fi
    if openssl s_client -help 2>&1 | grep -E '^[[:space:]]*-quic' >/dev/null; then
        peer="$(timeout 20 openssl s_client -quic -connect "127.0.0.1:${TT_PORT}" -servername "${T_SNI}" -alpn h3 \
            </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
        if [[ -n "${peer}" && "${peer}" == "${own}" ]]; then TT_VPS_H3="ok"; else TT_VPS_H3="fail"; fi
    fi
    return 0
}
