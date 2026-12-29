# =============================================================================
step 1 "System check"
OS_ID="$(. /etc/os-release && echo "${ID:-}")"
OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-}")"
OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-}")"
[[ "${OS_ID}" == "ubuntu" ]] || die "this script is for Ubuntu, but this is: ${OS_NAME:-unknown system}."
[[ "${OS_VER}" == "26.04" || "${OS_VER}" == "24.04" ]] \
    || warn "Tested on Ubuntu 26.04 and 24.04, this is ${OS_NAME}; continuing."
command -v systemctl >/dev/null 2>&1 || die "systemd is required."
ARCH="$(dpkg --print-architecture)"
case "${ARCH}" in
    amd64) HY2_SHA256="${HY2_SHA256_AMD64}"; XRAY_ZIP="Xray-linux-64.zip"; XRAY_SHA256="${XRAY_SHA256_AMD64}"
           TT_ARCH="x86_64"; TT_SHA256="${TT_SHA256_AMD64}" ;;
    arm64) HY2_SHA256="${HY2_SHA256_ARM64}"; XRAY_ZIP="Xray-linux-arm64-v8a.zip"; XRAY_SHA256="${XRAY_SHA256_ARM64}"
           TT_ARCH="aarch64"; TT_SHA256="${TT_SHA256_ARM64}" ;;
    *) die "architecture ${ARCH} is not supported (amd64 or arm64 required)." ;;
esac
migrate_old_layout
# --import: the state of the old server is validated and put in place here, before any
# state is read below (a new server then continues as a new node with the same secrets).
if [[ -n "${NODE_IMPORT_FILE}" ]]; then import_node "${NODE_IMPORT_FILE}"; fi
load_ports
[[ "${HY2_PORT}" =~ ^[0-9]{1,5}$ ]] && (( HY2_PORT >= 1 && HY2_PORT <= 65535 )) \
    || die "HY2_PORT must be a number from 1 to 65535."
[[ "${REALITY_PORT}" =~ ^[0-9]{1,5}$ ]] && (( REALITY_PORT >= 1 && REALITY_PORT <= 65535 )) \
    || die "REALITY_PORT must be a number from 1 to 65535."
[[ "${REALITY_ENABLE}" == "0" || "${REALITY_ENABLE}" == "1" ]] || die "REALITY_ENABLE must be 0 or 1."
[[ "${SCANNER_BLOCK}" == "0" || "${SCANNER_BLOCK}" == "1" ]] || die "SCANNER_BLOCK must be 0 or 1."
[[ "${TT_ENABLE}" == "0" || "${TT_ENABLE}" == "1" ]] || die "TT_ENABLE must be 0 or 1."
[[ "${TT_PORT}" =~ ^[0-9]{1,5}$ ]] && (( TT_PORT >= 1 && TT_PORT <= 65535 )) \
    || die "TT_PORT must be a number from 1 to 65535."
[[ "${PANEL_PORT}" =~ ^[0-9]{1,5}$ ]] && (( PANEL_PORT >= 1 && PANEL_PORT <= 65535 )) \
    || die "PANEL_PORT must be a number from 1 to 65535."
[[ -z "${PANEL_VPN}" || "${PANEL_VPN}" == "0" || "${PANEL_VPN}" == "1" ]] || die "PANEL_VPN must be 0 or 1."
if [[ "${TT_ENABLE}" == "1" ]] && (( TT_PORT == HY2_PORT || TT_PORT == REALITY_PORT )); then
    die "TT_PORT must differ from HY2_PORT and REALITY_PORT (TrustTunnel uses both TCP and UDP)."
fi
[[ "${REALITY_FP}" =~ ^[a-z0-9]+$ ]] || die "REALITY_FP must be a fingerprint name, for example chrome or firefox."
load_candidates
[[ -z "${REALITY_SNI}" || "${REALITY_SNI}" =~ ${DOMAIN_RE} ]] || die "REALITY_SNI must be a domain name."
[[ -z "${HY2_SNI}" || "${HY2_SNI}" == "auto" || "${HY2_SNI}" =~ ${DOMAIN_RE} ]] || die "HY2_SNI must be a domain name or auto."
[[ -z "${TT_SNI}" || "${TT_SNI}" == "auto" || "${TT_SNI}" =~ ${DOMAIN_RE} ]] || die "TT_SNI must be a domain name or auto."
[[ -z "${HY2_MASQUERADE_URL}" || "${HY2_MASQUERADE_URL}" == "auto" || "${HY2_MASQUERADE_URL}" =~ ${URL_RE} ]] \
    || die "HY2_MASQUERADE_URL must start with http:// or https:// (or be auto)."
[[ -z "${PUBLIC_IP}" ]] || is_public_ipv4 "${PUBLIC_IP}" || die "PUBLIC_IP must be a public IPv4 address."
[[ "${AUTO_REBOOT_TIME}" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "AUTO_REBOOT_TIME must be in HH:MM format."
[[ -z "${GLOBALPING}" || "${GLOBALPING}" == "0" || "${GLOBALPING}" == "1" ]] || die "GLOBALPING must be 0 or 1."
[[ -z "${NODE_NAME}" || "${NODE_NAME}" == "auto" || "${NODE_NAME}" == "none" || "${NODE_NAME}" =~ ${NAME_RE} ]] \
    || die "NODE_NAME must be 1-16 letters, digits or - (e.g. PL), auto or none."

detect_ssh_ports
ok "${OS_NAME}, ${ARCH}; SSH listens on port(s): ${SSH_PORTS[*]}"
install_recover
recover_interrupted
if trial_active; then
    info "A Reality trial was running; ending it before the update."
    trial_stop
fi
load_hy2_state
load_clients
if [[ "${VT_RECONFIGURE}" == "1" ]] && (( ${#CL_NAMES[@]} )); then
    renew_client_secrets
    info "VT_RECONFIGURE=1: the added clients get new credentials too (${CL_NAMES[*]})."
fi
load_node_name
# A node that already works is never rebooted by a re-run (clients would drop).
NODE_EXISTED=0
if [[ -s "${HY2_STATE}" || -s "${XRAY_STATE}" || -s "${TT_STATE}" ]]; then NODE_EXISTED=1; fi
# A server that only received an imported node is a new server (no clients are connected to it).
if (( IMPORT_FRESH == 1 )); then NODE_EXISTED=0; fi
if (( NODE_EXISTED == 1 )); then
    FW_OLD_REALITY_PORT="$(sed -n 's/^    "port": \([0-9]\{1,5\}\),$/\1/p' "${XRAY_DIR}/config.json" 2>/dev/null | head -n 1 || true)"
    FW_OLD_TT_PORT="$(sed -n 's/^listen_address = "0\.0\.0\.0:\([0-9]\{1,5\}\)"$/\1/p' "${TT_DIR}/vpn.toml" 2>/dev/null | head -n 1 || true)"
    [[ -n "${FW_OLD_REALITY_PORT}" ]] || FW_OLD_REALITY_PORT="${REALITY_PORT}"
    [[ -n "${FW_OLD_TT_PORT}" ]] || FW_OLD_TT_PORT="${TT_PORT}"
    if [[ -s "${XRAY_DIR}/config.json" ]] && systemctl is-enabled --quiet xray.service 2>/dev/null; then FW_OLD_REALITY_ENABLE=1; fi
    if [[ -s "${TT_DIR}/vpn.toml" ]] && systemctl is-enabled --quiet trusttunnel.service 2>/dev/null; then FW_OLD_TT_ENABLE=1; fi
fi
if [[ -n "${H_PORT}" && "${H_PORT}" != "${HY2_PORT}" ]]; then
    info "The node is already configured on port ${H_PORT}/UDP; using it."
    HY2_PORT="${H_PORT}"
fi
PORT_BUSY=""
while IFS= read -r line; do
    if [[ -n "${line}" && "${line}" != *'"hysteria"'* ]]; then PORT_BUSY="${line}"; fi
done < <(ss -Hulpn "sport = :${HY2_PORT}" 2>/dev/null || true)
[[ -z "${PORT_BUSY}" ]] || die "UDP port ${HY2_PORT} is already used by another program: ${PORT_BUSY}"
ok "UDP port ${HY2_PORT} is free for Hysteria"
if [[ "${REALITY_ENABLE}" == "1" ]]; then
    PORT_BUSY=""
    while IFS= read -r line; do
        if [[ -n "${line}" && "${line}" != *'"xray"'* ]]; then PORT_BUSY="${line}"; fi
    done < <(ss -Htlpn "sport = :${REALITY_PORT}" 2>/dev/null || true)
    [[ -z "${PORT_BUSY}" ]] || die "TCP port ${REALITY_PORT} is already used by another program: ${PORT_BUSY}
  Free it, or install without VLESS Reality:  REALITY_ENABLE=0 bash $0"
    ok "TCP port ${REALITY_PORT} is free for VLESS Reality"
fi
if [[ "${TT_ENABLE}" == "1" ]]; then
    PORT_BUSY=""
    while IFS= read -r line; do
        if [[ -n "${line}" && "${line}" != *'"trusttunnel_end'* ]]; then PORT_BUSY="${line}"; fi
    done < <(ss -Htulpn "sport = :${TT_PORT}" 2>/dev/null || true)
    [[ -z "${PORT_BUSY}" ]] || die "port ${TT_PORT} (TCP/UDP) is already used by another program: ${PORT_BUSY}
  Free it, pick another one (TT_PORT=...), or install without TrustTunnel:  TT_ENABLE=0 bash $0"
    ok "Port ${TT_PORT} TCP+UDP is free for TrustTunnel"
fi
