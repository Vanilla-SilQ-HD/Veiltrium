# =============================================================================
step 12 "Verification"
CHECK_FAIL=0
if (( ${#ROLLBACKS[@]} )); then CHECK_FAIL=1; fi   # a requested change did not happen
ok "Hysteria listens on ${HY2_PORT}/UDP"
traffic_endpoints_check

# Isolation: root can reach SSH, the proxy services cannot
PROXY_USERS=(hysteria)
[[ -n "${R_SITE}" ]] && PROXY_USERS+=(xray)   # xray is running: verified, or the previous config restored
(( TT_OK == 0 )) || PROXY_USERS+=(trusttunnel)
if timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/${SSH_PORTS[0]}" 2>/dev/null; then
    for u in "${PROXY_USERS[@]}"; do
        if timeout 5 runuser -u "${u}" -- bash -c "exec 3<>/dev/tcp/127.0.0.1/${SSH_PORTS[0]}" 2>/dev/null; then
            warn "Isolation does NOT work: service ${u} reached the server's SSH"; CHECK_FAIL=1
        else
            ok "Isolation works: service ${u} cannot connect to the server itself"
        fi
    done
else
    info "SSH does not listen on 127.0.0.1; skipping the direct isolation check"
fi

# End-to-end check: a real Hysteria client with certificate pinning
hy2_client_test "${HY2_SNI}" "${CERT_SHA}"
HY2_VPS="failed"
if (( HY2_E2E == 0 )); then
    HY2_VPS="verified"
    ok "The client connected with certificate pinning and opened a website through the proxy"
else
    warn "End-to-end check failed (no answer from the test sites through the proxy). Client log:"
    sed 's/^/      /' "${TMPD}/client.log" | tail -15
    CHECK_FAIL=1
fi
if [[ "${PROXY_LOCAL_RC}" == "97" ]]; then
    ok "SSH on the server itself cannot be reached through the proxy (connection refused)"
else
    warn "The server itself was reachable through the proxy (curl rc=${PROXY_LOCAL_RC})"; CHECK_FAIL=1
fi
SECURITY_SCORE="$(systemd-analyze security hysteria-server.service --no-pager 2>/dev/null | tail -1 | grep -oE '[0-9]+\.[0-9]+ [A-Z_]+' || true)"
if [[ -n "${SECURITY_SCORE}" ]]; then ok "systemd sandbox score for Hysteria: ${SECURITY_SCORE} (lower is better)"; fi

if [[ "${REALITY_ENABLE}" == "1" ]]; then
    if (( REALITY_OK == 1 )); then
        ok "The VLESS Reality client connected and opened a website through the proxy"
        if [[ "${REALITY_SSH_BANNER}" == *SSH-* ]]; then
            warn "SSH on the server itself was reachable through VLESS Reality"; CHECK_FAIL=1
        else
            ok "SSH on the server itself cannot be reached through VLESS Reality"
        fi
        # What a prober without the key sees: the real certificate of the mask site
        if [[ "${RP_FALLBACK}" == "ok" ]]; then
            ok "A probe without the key on ${REALITY_PORT}/TCP sees the real certificate of ${R_SITE}"
        else
            warn "A probe without the key on ${REALITY_PORT}/TCP did not get the certificate of ${R_SITE}"; CHECK_FAIL=1
        fi
        SECURITY_SCORE="$(systemd-analyze security xray.service --no-pager 2>/dev/null | tail -1 | grep -oE '[0-9]+\.[0-9]+ [A-Z_]+' || true)"
        if [[ -n "${SECURITY_SCORE}" ]]; then ok "systemd sandbox score for Xray: ${SECURITY_SCORE}"; fi
    else
        warn "VLESS Reality does not work (see step 9)"; CHECK_FAIL=1
    fi
fi

TT_CERT_SHA=""
if [[ "${TT_ENABLE}" == "1" ]]; then
    if (( TT_OK == 1 )) && [[ -n "${TT_URL}" ]]; then
        TT_CERT_SHA="$(cert_sha256 "${TT_DIR}/cert.pem")"
        # The endpoint must present exactly the certificate embedded in the client link.
        tt_checks
        if [[ "${TT_VPS_H2}" == "ok" ]]; then
            ok "TrustTunnel answers on ${TT_PORT}/TCP with its pinned certificate"
        else
            warn "TrustTunnel on ${TT_PORT}/TCP did not present the expected certificate"; CHECK_FAIL=1
        fi
        case "${TT_VPS_H3}" in
            ok) ok "TrustTunnel answers on ${TT_PORT}/UDP (HTTP/3) with its pinned certificate" ;;
            fail) warn "TrustTunnel on ${TT_PORT}/UDP (HTTP/3) did not present the expected certificate"; CHECK_FAIL=1 ;;
            *) info "TrustTunnel HTTP/3 not checked here (this OpenSSL has no QUIC client)" ;;
        esac
        SECURITY_SCORE="$(systemd-analyze security trusttunnel.service --no-pager 2>/dev/null | tail -1 | grep -oE '[0-9]+\.[0-9]+ [A-Z_]+' || true)"
        if [[ -n "${SECURITY_SCORE}" ]]; then ok "systemd sandbox score for TrustTunnel: ${SECURITY_SCORE}"; fi
    else
        TT_VPS_H2="failed"
        warn "TrustTunnel does not work (see step 11)"; CHECK_FAIL=1
    fi
fi

firewall_finish
russia_check
