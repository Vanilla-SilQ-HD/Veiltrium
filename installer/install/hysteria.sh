# =============================================================================
step 10 "Hysteria node"
# Hysteria's TLS identity is its own: kept between runs and never copied from the
# Reality site. A new node (or HY2_SNI=auto) gets its own name from the candidates.
if [[ "${HY2_SNI}" == "auto" || ( -z "${HY2_SNI}" && -z "${H_SNI}" ) ]]; then
    HY2_SNI="$(pick_independent_sni "${R_SITE}" "$(sed -n "s/^T_SNI=//p" "${TT_STATE}" 2>/dev/null | head -n 1 || true)")"
    info "Hysteria SNI: ${HY2_SNI} (chosen separately from the Reality site)"
elif [[ -z "${HY2_SNI}" ]]; then
    HY2_SNI="${H_SNI}"
fi
if [[ -n "${R_SITE}" && "${HY2_SNI}" == "${R_SITE}" ]]; then
    info "Note: Hysteria uses the same SNI as Reality (${R_SITE}), as nodes from before 2026-10-09 do."
    info "      A separate name: HY2_SNI=auto (new certificate, same password; update the hysteria2 link)."
fi
if [[ "${HY2_MASQUERADE_URL}" == "auto" ]]; then H_MASQ="auto"
elif [[ -n "${HY2_MASQUERADE_URL}" ]]; then H_MASQ="${HY2_MASQUERADE_URL}"
elif [[ -z "${H_MASQ}" ]]; then H_MASQ="auto"; fi
if [[ "${H_MASQ}" == "auto" ]]; then HY2_MASQ_URL="https://${HY2_SNI}"; else HY2_MASQ_URL="${H_MASQ}"; fi
if [[ -z "${PUBLIC_IP}" ]]; then
    PUBLIC_IP="$(detect_public_ip)"
    [[ -n "${PUBLIC_IP}" ]] || die "could not detect the server's public IPv4; set it manually: PUBLIC_IP=x.x.x.x bash $0"
    is_public_ipv4 "${PUBLIC_IP}" || warn "The server has no public IPv4 of its own (${PUBLIC_IP}); if it is behind NAT, set PUBLIC_IP."
fi
# A saved list may name this server itself (a standby deployed from an export of the
# main node): drop it quietly; an explicit STANDBY_HOSTS with our own address stays an error.
if [[ -z "${STANDBY_HOSTS}" && ",${N_STANDBY}," == *",${PUBLIC_IP},"* ]]; then
    N_STANDBY="$(tr ',' '\n' <<<"${N_STANDBY}" | grep -vxF -- "${PUBLIC_IP}" | paste -sd, - || true)"
    info "This server (${PUBLIC_IP}) is not its own standby: removed from the saved standby list"
fi
standby_parse "${N_STANDBY}" "${PUBLIC_IP}" || die "${STANDBY_ERR}"
if (( ${#STANDBY[@]} )); then info "Standby servers in the client links and configs: ${STANDBY[*]} (assumed to use the same ports)"; fi
# The node name in client apps (Veiltrium-<name>): explicit setting, else the saved one,
# else the server's country code (detected once, then saved).
N_KNOWN=1
if [[ "${NODE_NAME}" == "auto" || ( -z "${NODE_NAME}" && "${N_SAVED}" == "0" ) ]]; then
    N_NAME="$(detect_country)"
    if [[ -z "${N_NAME}" ]]; then
        N_KNOWN=0
        info "Could not detect the server's country (tried again on the next run); a node name can be set with NODE_NAME=XX."
    fi
elif [[ "${NODE_NAME}" == "none" ]]; then
    N_NAME=""
elif [[ -n "${NODE_NAME}" ]]; then
    N_NAME="${NODE_NAME}"
fi
save_node_name "${N_KNOWN}"
ok "Node name in client apps: ${LABEL}"
install -d -m 750 -o root -g hysteria "${HY2_DIR}"
# A node that exists on disk is changed as a transaction: if the new settings do not
# work (or the run is cut off), the previous files come back.
HY2_TXN=0
if (( IMPORT_FRESH == 0 )) && [[ -e "${HY2_CONFIG}" || -e "${HY2_CERT}" ]]; then
    txn_begin hysteria hysteria-server.service "${HY2_CERT}" "${HY2_KEY}" "${HY2_CONFIG}" "${HY2_STATE}"
    HY2_TXN=1
fi
NEW_CERT=1
if [[ -n "${H_PASSWORD}" ]]; then
    if [[ "${H_SNI}" == "${HY2_SNI}" && \
          "$(openssl x509 -in "${HY2_CERT}" -noout -checkhost "${HY2_SNI}" 2>/dev/null || true)" == *"does match"* ]]; then
        NEW_CERT=0
        ok "The node is already configured; password and certificate kept (new ones: VT_RECONFIGURE=1)"
    else
        warn "Hysteria SNI changes: ${H_SNI} -> ${HY2_SNI}. Same password, new certificate: update the link on your clients."
        CHANGES+=("hysteria2: SNI ${H_SNI} -> ${HY2_SNI}, new certificate (password unchanged)")
        LINKS_CHANGED+=("hysteria2: new link (sni and certificate pin)")
    fi
else
    H_PASSWORD="$(openssl rand -hex 24)"
    H_AUTH="userpass"          # a new node: a password per client from the start
fi
if (( ${#CL_NAMES[@]} )); then H_AUTH="userpass"; fi
set_hy2_auth_main
if (( NEW_CERT == 1 )); then
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "${HY2_KEY}.new" -out "${HY2_CERT}.new" -days 3650 -subj "/CN=${HY2_SNI}" \
        -addext "subjectAltName=DNS:${HY2_SNI}" -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
        >/dev/null 2>&1 || die "could not create the certificate."
    mv -f "${HY2_KEY}.new" "${HY2_KEY}"
    mv -f "${HY2_CERT}.new" "${HY2_CERT}"
    ok "Self-signed certificate created for ${HY2_SNI} (clients pin its fingerprint)"
fi
chown root:hysteria "${HY2_KEY}" "${HY2_CERT}"
chmod 640 "${HY2_KEY}"
chmod 644 "${HY2_CERT}"

# Traffic counters: the statistics API on a loopback port with a secret, both kept between runs.
H_STATS_PORT="$(stats_port_pick "${H_STATS_PORT}" hysteria "${HY2_PORT}" "${REALITY_PORT}" "${TT_PORT}" "${PANEL_PORT}" "${R_STATS_PORT}")"
[[ "${H_STATS_SECRET}" =~ ^[0-9a-f]{48}$ ]] || H_STATS_SECRET="$(openssl rand -hex 24)"
install -m 640 -o root -g hysteria /dev/null "${HY2_CONFIG}.new"
hy2_server_yaml "${HY2_CONFIG}.new"
HY2_RESTART=1
if cmp -s "${HY2_CONFIG}.new" "${HY2_CONFIG}" 2>/dev/null && (( NEW_CERT == 0 )); then HY2_RESTART=0; fi
mv -f "${HY2_CONFIG}.new" "${HY2_CONFIG}"

save_hy2_state

CERT_SHA="$(cert_sha256 "${HY2_CERT}")"
PK_SHA="$(cert_pubkey_sha256 "${HY2_CERT}")"
H_NOT_AFTER="$(cert_not_after "${HY2_CERT}")"
[[ "${CERT_SHA}" =~ ^[0-9a-f]{64}$ && "${PK_SHA}" =~ ^[A-Za-z0-9+/]{43}=$ ]] \
    || die "could not compute the certificate fingerprints."

systemctl enable hysteria-server.service >/dev/null 2>&1
HY2_RESTARTED=0
if (( HY2_RESTART == 1 || RESTART_HY2 == 1 )) || ! systemctl is-active --quiet hysteria-server.service; then
    systemctl restart hysteria-server.service || true
    HY2_RESTARTED=1
fi
HY2_UP=0
if wait_listening -Hulpn "${HY2_PORT}" hysteria; then HY2_UP=1; fi
if (( HY2_TXN == 1 && HY2_RESTART == 1 )); then
    # Changed settings must pass a real client check before they are kept.
    if (( HY2_UP == 1 && HY2_RESTARTED == 1 )); then
        hy2_client_test "${HY2_SNI}" "${CERT_SHA}"
        if (( HY2_E2E != 0 )); then HY2_UP=0; fi
    fi
    if (( HY2_UP == 1 )); then
        txn_commit hysteria
    else
        journalctl -u hysteria-server --no-pager -n 30 || true
        txn_restore hysteria
        alert_notify rollback "the new Hysteria settings did not work; the previous settings were restored."
        die "the new Hysteria settings did not work; the previous settings (password, certificate, link) were restored."
    fi
else
    # unchanged files (a binary update or a stopped service only): nothing to roll back
    if (( HY2_TXN == 1 )); then txn_commit hysteria; fi
fi
if (( HY2_UP == 0 )); then
    journalctl -u hysteria-server --no-pager -n 30 || true
    die "the hysteria-server service did not start."
fi
ok "Hysteria: port ${HY2_PORT}/UDP, SNI ${HY2_SNI}, masquerade ${HY2_MASQ_URL}"
HOST="${PUBLIC_IP}"
