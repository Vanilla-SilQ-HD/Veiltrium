#!/usr/bin/env bash
# =============================================================================
#  Veiltrium - Secure Multi-Protocol VPN Deployment
#  https://github.com/Vanilla-SilQ-HD/Veiltrium
#
#  veiltrium.sh: self-contained, hardened installer for Hysteria 2,
#  VLESS Reality (Xray), TrustTunnel and AmneziaWG on Ubuntu 24.04 or 26.04.
#  Upstream proxy binaries and Veiltrium components are SHA-256 pinned.
#  Generated from installer/modules.txt by tools/build-installer.py.
#  New supported nodes try AmneziaWG and offer direct RU profiles. Use
#  RU_BYPASS=0 for a full tunnel or AWG_ENABLE=0 to skip AmneziaWG.
#  SUB_DOMAIN=auto accepts Let's Encrypt terms for automatic IPv4 subscriptions.
#  Set SUB_DOMAIN=none to skip them, or supply a domain and trusted TLS pair.
#
#  Nodes installed by the earlier hy2-secure-install.sh move to the Veiltrium
#  names on their first run of this script: state, keys, passwords and links are
#  kept; HY2_RECONFIGURE and HY2_AUTO_REBOOT still work as old names.
#
#  One run as root (first interactive install offers optional subscriptions):
#    1. upgrades the system and enables automatic security updates;
#    2. hardens SSH WITHOUT disabling password login;
#    3. opens SSH, proxy ports and an optional subscription port with nftables;
#    4. enables fail2ban and kernel hardening;
#    5. installs the proxies as separate users in a systemd sandbox;
#    6. blocks the proxies from reaching the server itself and private networks;
#    7. picks the Reality mask site by measured, reproducible checks with a real
#       Reality client (see "Reality mask site selection" below);
#    8. configures every protocol, tests the connections and prints the links.
#
#  Each protocol keeps its own TLS identity, saved between runs:
#    - VLESS Reality: target/serverNames = a real third-party HTTPS site;
#    - Hysteria 2: its own self-signed certificate, pinned by the clients;
#    - TrustTunnel: its own self-signed certificate, embedded in the tt:// link.
#  Changing the Reality site never touches the Hysteria or TrustTunnel
#  certificates, and no secret (password, key, UUID, shortId) changes unless
#  VT_RECONFIGURE=1 is given.
#
#  Re-running is safe: passwords, keys, certificates and the chosen sites are
#  kept. Settings given as variables (HY2_SNI, TT_SNI, HY2_MASQUERADE_URL,
#  REALITY_CANDIDATES) are saved and stay in effect on later runs.
#
#  Modes:
#    --standby-status          compare recorded standby state snapshots
#    --standby-receipt         print a signed state snapshot (valid 24 h)
#    --verify-standby TOKEN    record a configured standby's signed snapshot
#    bash veiltrium.sh                     install / update / repair
#    bash veiltrium.sh --update            download the newest release, check it, run it as an install
#    bash veiltrium.sh --check-update      is a newer release out? (no changes)
#
#  Reality site:
#    bash veiltrium.sh --reselect-reality  re-evaluate the Reality site
#                                                   (only the VLESS sni changes)
#    bash veiltrium.sh --dry-run           what --reselect-reality would do; no changes
#    bash veiltrium.sh --trial-reality SITE[,SITE]   temporary extra Reality
#                                                   names for a probe from home; auto-revert
#    bash veiltrium.sh --trial-stop        end a Reality trial now
#
#  Clients:
#    bash veiltrium.sh --add-client NAME   a new client: own credentials for all protocols
#    bash veiltrium.sh --remove-client NAME   revoke a client
#    bash veiltrium.sh --reset-client NAME new credentials for a client (the old ones stop working)
#    bash veiltrium.sh --set-client NAME [--limit SIZE|none] [--expires YYYY-MM-DD|none] [--reset none|daily|weekly|monthly]
#                                          traffic limit, expiry date and periodic reset of an added client
#    bash veiltrium.sh --disable-client NAME   stop accepting a client (kept; --enable-client brings it back)
#    bash veiltrium.sh --enable-client NAME    accept a disabled client again
#    bash veiltrium.sh --enforce           apply limits and expiry now (the traffic timer does it every 5 minutes)
#    bash veiltrium.sh --list-clients      the clients of this node
#    bash veiltrium.sh --show-client NAME  connection details of a client (main: the first one)
#    bash veiltrium.sh --subscribe NAME FORMAT  issue or replace a personal subscription (singbox, happ, hiddify, hiddify-awg)
#    bash veiltrium.sh --subscription NAME  show the personal subscription URL and QR
#    bash veiltrium.sh --unsubscribe NAME   revoke profile downloads
#    bash veiltrium.sh --refresh-feeds      refresh routes, TLS and subscriptions
#    bash veiltrium.sh --qr NAME           terminal QR codes of a client's links (main: the first one)
#    bash veiltrium.sh --traffic           traffic per client (up/down, last seen); --json - for JSON
#    bash veiltrium.sh --traffic-reset     set all traffic counters to zero
#
#  Checks and alerts:
#    bash veiltrium.sh --status --json -   a fast overview as JSON (no tests, no secrets)
#    bash veiltrium.sh --diagnose          check the node; no changes
#    bash veiltrium.sh --check-russia      can Russian networks reach this server? (Globalping)
#    bash veiltrium.sh --import-mts FILE   import results of tools/keenetic-vpn-probe.sh (optional)
#    bash veiltrium.sh --test-alert        send a test message to the alert channels (ALERT_*)
#    bash veiltrium.sh --audit [N]         the last N (default 50) lines of the audit log
#
#  The node itself:
#    bash veiltrium.sh --panel-password    a new web panel password (signs everybody out)
#    bash veiltrium.sh --export FILE      pack this node (all secrets, encrypted with a passphrase)
#    bash veiltrium.sh --import FILE       install on a new server with the same secrets (links differ
#                                                   only by the address)
#    bash veiltrium.sh --uninstall         remove Veiltrium from this server (asks to type "uninstall";
#                                                   SSH, fail2ban, updates and sysctl hardening stay)
#    bash veiltrium.sh --help
#
#  Standby servers: deploy a second VPS from an export of this node, then run
#  STANDBY_HOSTS=<its IPv4>[,more] bash veiltrium.sh here (saved; "none" clears). Every link,
#  sing-box outbound (with a urltest group) and the AWG Manager group then also list the
#  standby servers (same ports assumed). Re-export after adding or removing clients.
#
#  To regenerate everything:  VT_RECONFIGURE=1 bash veiltrium.sh
#  Without VLESS Reality:     REALITY_ENABLE=0 bash veiltrium.sh
# =============================================================================
if [ -z "${BASH_VERSION:-}" ]; then
    echo "Run it with bash:  bash $0"
    exit 1
fi
set -Eeuo pipefail
umask 022

SCRIPT_VERSION="2027-01-01.1"

# ---- Pinned versions (change only together with the checksums) -------------
HY2_VERSION="v2.14.0"
HY2_SHA256_AMD64="fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2"
HY2_SHA256_ARM64="e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab"
# Xray 26.9.8+ requires X25519MLKEM768 in the Reality ClientHello. Use a current
# AWG Manager build or another compatible client; stock sing-box 1.14.4 rejects it.
XRAY_VERSION="v26.11.9"
XRAY_SHA256_AMD64="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
XRAY_SHA256_ARM64="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"
# TrustTunnel endpoint (TrustTunnel/TrustTunnel), latest stable release
TT_VERSION="v1.3.1"
TT_SHA256_AMD64="29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97"
TT_SHA256_ARM64="b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238"

# Veiltrium web panel: this repository's own release, SHA-256 pinned like the proxies.
PANEL_VERSION="panel-v0.4.0"
PANEL_SHA256_AMD64="47fb07c13bfcc8a6b4a8a7823f097f53495527feb9d98a06fe65945db1d2cf52"
PANEL_SHA256_ARM64="09eefffcb1017ff0ea0781cca2b1734e7119ec6793d71cdd0f77773df80dad54"

# The node helper is independent of the optional panel. Both are published by
# the same component release and checked before first execution.
AWG_VERSION="v3.1.20261221"
NODE_SHA256_AMD64="c96a9917d15f8487b36c8075d941570735822b931fb3bed18a2f500465847483"
NODE_SHA256_ARM64="daaab85e074bd1d2b47e0491f4d33c6349199363258ad59c71c84e5b3f24fd03"
NODE_BINARY="${NODE_BINARY:-}"                   # explicit local development build only
AWG_ENABLE="${AWG_ENABLE:-}"                     # new nodes with TUN: on; existing nodes: keep
AWG_PORT="${AWG_PORT:-}"                         # automatic UDP port, kept across upgrades
AWG_MTU="${AWG_MTU:-}"                           # auto from egress MTU, or an explicit safe value
RU_BYPASS="${RU_BYPASS:-}"                       # new nodes: direct Russian routes, 0: full tunnel
HY2_PORT_GIVEN="${HY2_PORT:+1}"

# ---- Settings (can be overridden with environment variables) ---------------
HY2_PORT="${HY2_PORT:-443}"
# Reality mask site candidates. All checked on 2026-10-07: reachable from
# Russia, TLS 1.3 + h2 + X25519, and a real Reality handshake works with them
# (www.microsoft.com, www.playstation.com and www.hp.com failed and are left out).
# The order only breaks ties: the site is chosen by measurements (see below).
DEFAULT_CANDIDATES="www.amazon.com www.yahoo.com www.samsung.com www.sony.com www.aliexpress.com www.nvidia.com www.intel.com www.lenovo.com www.asus.com www.toyota.com"
# Explicit list (saved for later runs; "default" goes back to the built-in list).
# MASK_SITES is the old name of the same setting.
REALITY_CANDIDATES="${REALITY_CANDIDATES:-${MASK_SITES:-}}"
REALITY_SNI="${REALITY_SNI:-}"                 # one fixed Reality site (checked before use)
REALITY_RESELECT="${REALITY_RESELECT:-0}"      # 1: re-evaluate the Reality site (same keys)
HY2_SNI="${HY2_SNI:-}"                         # Hysteria SNI; saved; "auto": a candidate other than the Reality site
HY2_MASQUERADE_URL="${HY2_MASQUERADE_URL:-}"   # saved; "auto": https://<Hysteria SNI>
TT_SNI="${TT_SNI:-}"                           # TrustTunnel hostname; saved; "auto": a candidate other than Reality/Hysteria
REALITY_ENABLE_GIVEN="${REALITY_ENABLE:+1}"    # given explicitly: wins over an imported node's setting
REALITY_ENABLE="${REALITY_ENABLE:-1}"          # 0: no VLESS Reality
REALITY_PORT_GIVEN="${REALITY_PORT:+1}"       # given explicitly: change the port; else keep the node's
REALITY_PORT="${REALITY_PORT:-443}"
REALITY_FP="${REALITY_FP:-chrome}"             # TLS client fingerprint (uTLS)
TT_ENABLE_GIVEN="${TT_ENABLE:+1}"
TT_ENABLE="${TT_ENABLE:-1}"                    # 0: no TrustTunnel
TT_PORT_GIVEN="${TT_PORT:+1}"
TT_PORT="${TT_PORT:-8443}"                     # TrustTunnel listens on TCP and UDP on this port
PUBLIC_IP="${PUBLIC_IP:-}"                     # empty: detected automatically
# Node name in client apps: "Veiltrium-<NODE_NAME>". Saved; empty on a new node: the
# server's country code (e.g. PL); "auto": detect again; "none": just "Veiltrium".
NODE_NAME="${NODE_NAME:-}"
# Standby servers (comma-separated public IPv4, max 3; "none" clears; saved): copies of this node
# on the same ports, added to every client link/config so clients switch if this address is blocked.
STANDBY_HOSTS="${STANDBY_HOSTS:-}"
GLOBALPING="${GLOBALPING:-}"                   # 1 (default, saved): check from Russian networks that the server's
                                               # address answers (Globalping probes; the address is sent to them); 0: off
# Domains blocked in Russia by the RKN (curated, without sites that only geoblock Russians):
# a blocked name is never chosen as the Reality site or a server name.
RU_BLOCKLISTS="${RU_BLOCKLISTS:-https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Categories/block.lst}"
PANEL_ENABLE="${PANEL_ENABLE:-1}"              # 0: no web panel
PANEL_PORT_GIVEN="${PANEL_PORT:+1}"             # given explicitly: change the port; else keep the node's
PANEL_PORT="${PANEL_PORT:-2096}"               # the panel listens on 127.0.0.1 only (SSH tunnel)
PANEL_BINARY="${PANEL_BINARY:-}"               # a local panel binary instead of the release (tests)
PANEL_VPN="${PANEL_VPN:-}"                     # 1 (default, saved): the panel also through VLESS Reality, with a
                                               # separate admin profile (no new open port); 0: SSH tunnel only
SCANNER_BLOCK="${SCANNER_BLOCK:-1}"            # 1: proxy ports stay silent for known scanner networks
VT_RECONFIGURE="${VT_RECONFIGURE:-${HY2_RECONFIGURE:-0}}"   # 1: new passwords, keys and certificates
VT_AUTO_REBOOT="${VT_AUTO_REBOOT:-${HY2_AUTO_REBOOT:-1}}"   # 1: a NEW node reboots in a minute if updates require it
AUTO_REBOOT_TIME="${AUTO_REBOOT_TIME:-01:30}"
MTS_MAX_AGE_DAYS="${MTS_MAX_AGE_DAYS:-14}"     # older home-network probe results are ignored
TRIAL_MINUTES="${TRIAL_MINUTES:-30}"

LOG_FILE="/var/log/veiltrium-install.log"
VT_ROOT_DIR="/root/veiltrium"                  # what root reads: client details, probe profile, panel password
CLIENT_FILE="${VT_ROOT_DIR}/client.txt"
PROBE_PROFILE="${VT_ROOT_DIR}/probe.env"
HY2_BIN="/usr/local/bin/hysteria"
HY2_DIR="/etc/hysteria"
HY2_CONFIG="${HY2_DIR}/config.yaml"
HY2_CERT="${HY2_DIR}/server.crt"
HY2_KEY="${HY2_DIR}/server.key"
HY2_STATE="${HY2_DIR}/node.env"
XRAY_BIN="/usr/local/bin/xray"
XRAY_DIR="/usr/local/etc/xray"
XRAY_STATE="${XRAY_DIR}/reality.env"
TT_BIN="/usr/local/bin/trusttunnel_endpoint"
TT_DIR="/etc/trusttunnel"
TT_STATE="${TT_DIR}/node.env"
SCANNER_DIR="/etc/veiltrium"
SCANNER_FILE="${SCANNER_DIR}/scanners.nft"
SCANNER_BIN="/usr/local/sbin/veiltrium-scanner-block"
CANDIDATES_FILE="${SCANNER_DIR}/reality-candidates"
PROBE_ENV="${SCANNER_DIR}/probe.env"           # key that authenticates home-network probe results
NODE_ENV="${SCANNER_DIR}/node.env"             # N_NAME: the saved node name
CLIENTS_DIR="${SCANNER_DIR}/clients"           # added clients: <name>.env with their credentials
CLIENT_FILES_DIR="${VT_ROOT_DIR}/clients"           # their connection details: <name>.txt
STATE_DIR="/var/lib/veiltrium"
REPORT_FILE="${STATE_DIR}/report.json"
SELECTION_FILE="${STATE_DIR}/reality-selection.json"
MTS_RECORDS="${STATE_DIR}/mts-records"
MTS_LAST_IMPORT="${STATE_DIR}/mts-last-import.json"
MTS_RUNS="${STATE_DIR}/mts-runs"
RUSSIA_FILE="${STATE_DIR}/russia.json"         # the last check from Russian networks (Globalping)
TRAFFIC_FILE="${STATE_DIR}/traffic.json"       # per-client traffic counters (see traffic_collect)
TRAFFIC_LOCK="/run/veiltrium-traffic.lock"     # its own lock: the timer and an install must not write at once
TXN_DIR="${STATE_DIR}/txn"                     # backups of changes in progress (see txn_begin)
FW_TXN=0
FW_OLD_REALITY_PORT=""; FW_OLD_TT_PORT=""
FW_OLD_REALITY_ENABLE=0; FW_OLD_TT_ENABLE=0
ENFORCE_FAILED="${STATE_DIR}/enforce-failed"      # set while a timer-started --enforce runs; left behind if it fails
RECOVER_BIN="/usr/local/sbin/veiltrium-recover"
CLI_BIN="/usr/local/bin/veiltrium"            # the short command (cli_wrapper_text)
WATCHDOG_UNIT="veiltrium-watchdog"
RUN_DIR="/run/veiltrium-trial"
TRIAL_CONFIG="${RUN_DIR}/xray-trial.json"
TRIAL_ENV="${RUN_DIR}/trial.env"
TRIAL_END="${RUN_DIR}/trial-end.sh"
TRIAL_DROPIN_DIR="/run/systemd/system/xray.service.d"
TRIAL_DROPIN="${TRIAL_DROPIN_DIR}/50-veiltrium-trial.conf"
TRIAL_UNIT="veiltrium-trial-end"
TOTAL_STEPS=13
PANEL_BIN="/usr/local/bin/veiltrium-panel"
AWG_STATE="${SCANNER_DIR}/amneziawg.json"
AWG_SERVER="${SCANNER_DIR}/awg-server.json"
AWG_UNIT="/etc/systemd/system/veiltrium-awg.service"
AWG_STATS="/run/veiltrium-awg/traffic.json"
RU_ROUTES="${SCANNER_DIR}/ru-routes.json"
NODE_BIN="/usr/local/lib/veiltrium/veiltrium-node"
NODE_TOOL=""
# Node-local HTTPS service. Never export its authority, TLS key or bearer grants.
SUB_DOMAIN="${SUB_DOMAIN:-}"
SUB_PORT="${SUB_PORT:-}"
SUB_CERT="${SUB_CERT:-}"
SUB_KEY="${SUB_KEY:-}"
SUB_CONFIG="${SCANNER_DIR}/feeds.conf"
SUB_ACME="${SCANNER_DIR}/feeds-acme"
SUB_GRANTS="${SCANNER_DIR}/feeds"
SUB_DIR="/var/lib/veiltrium-feeds"
SUB_GROUP=veiltrium-feeds
SUB_ACTIVE=0; SUB_AUTO=0; SUB_FIRST=0; SUB_SAVED=""; SUB_FIXED=""; SUB_READY=0; FEED_CREATED=0
AWG_ACTIVE=0; AWG_LISTEN=""; AWG_LINK_MTU=""; AWG_IPV4=""; AWG_IPV6=""
AWG_DEV=""; AWG_DEV6=""; AWG_PEERS=0
RU_READY=0; RU_DATE=""
PANEL_LIB="/usr/local/lib/veiltrium"            # the copy of this script the panel helper runs
PANEL_ETC="/etc/veiltrium-panel"                # readable by the panel's group (the node's own state is not)
PANEL_AUTH="${PANEL_ETC}/auth"
PANEL_FILE="${VT_ROOT_DIR}/panel.txt"
HELPER_SOCK="/run/veiltrium/helper.sock"
AUDIT_DIR="/var/log/veiltrium"
AUDIT_LOG="${AUDIT_DIR}/audit.log"
LOGROTATE_FILE="/etc/logrotate.d/veiltrium"
AUDIT_ACTION=""; AUDIT_TARGET=""; AUDIT_ROLLBACK=0   # set once a mode that changes the node starts (see audit_append)
