# ---- Short command: /usr/local/bin/veiltrium --------------------------------
# A small wrapper over the installed copy of this script. The text comes from here so a test
# can generate it with a stub script path ($1). To add a command, add one line to its case.
cli_wrapper_text() {
    printf '#!/bin/bash\n# veiltrium: short command (written by the installer)\nVT_SCRIPT=%q\n' "$1"
    cat <<'EOF'
if [[ ! -f "${VT_SCRIPT}" ]]; then
    echo "veiltrium: ${VT_SCRIPT} is missing; run the installer once (bash veiltrium.sh)." >&2
    exit 1
fi
cli_usage() {
    cat <<'USAGE'
Usage: veiltrium COMMAND [NAME|FILE]

  status           overview of the node (no tests)
  clients          list the clients
  add NAME         add a client (own credentials for all protocols)
  remove NAME      revoke a client
  reset NAME       new credentials for a client (the old ones stop working)
  limit NAME ...   traffic limit, expiry and reset of a client: --limit 50G --expires 2027-01-31 --reset monthly
  disable NAME     stop accepting a client (kept; enable brings it back)
  enable NAME      accept a disabled client again
  show NAME        connection details of a client (main: the first one)
  qr NAME          QR codes of a client's links
  traffic          traffic per client
  export FILE      pack this node for a new server (encrypted with a passphrase)
  standby-status   compare stored standby snapshots with the current node
  standby-receipt  signed state snapshot to paste on the primary node (valid 24 h)
  verify-standby TOKEN  record a configured standby's signed snapshot
  russia           can Russian networks reach this server?
  audit [N]        the last N lines of the audit log (default 50)
  test-alert       send a test message to the alert channels
  check-update     is a newer release out?
  update           download the newest release and install it
  diagnose         check the node; no changes
  panel-password   a new web panel password
  install          run the installer again (update or repair)
  uninstall        remove Veiltrium from this server (asks first)
  help             all modes and settings

Any option of the installer also works:  veiltrium --dry-run
USAGE
}
cmd="${1:-help}"
[[ $# -eq 0 ]] || shift
case "${cmd}" in
    -*)             exec bash "${VT_SCRIPT}" "${cmd}" "$@" ;;
    status)         set -- --status "$@" ;;
    clients)        set -- --list-clients "$@" ;;
    add)            set -- --add-client "$@" ;;
    remove)         set -- --remove-client "$@" ;;
    reset)          set -- --reset-client "$@" ;;
    limit)          set -- --set-client "$@" ;;
    disable)        set -- --disable-client "$@" ;;
    enable)         set -- --enable-client "$@" ;;
    show)           set -- --show-client "$@" ;;
    qr)             set -- --qr "$@" ;;
    traffic)        set -- --traffic "$@" ;;
    export)         set -- --export "$@" ;;
    standby-status) set -- --standby-status "$@" ;;
    standby-receipt) set -- --standby-receipt "$@" ;;
    verify-standby) set -- --verify-standby "$@" ;;
    russia)         set -- --check-russia "$@" ;;
    audit)          set -- --audit "$@" ;;
    test-alert)     set -- --test-alert "$@" ;;
    check-update)   set -- --check-update "$@" ;;
    update)         set -- --update "$@" ;;
    diagnose)       set -- --diagnose "$@" ;;
    panel-password) set -- --panel-password "$@" ;;
    uninstall)      set -- --uninstall "$@" ;;
    install)        set -- "$@" ;;
    help)           set -- --help ;;
    *)              echo "veiltrium: unknown command: ${cmd}" >&2; cli_usage >&2; exit 2 ;;
esac
exec bash "${VT_SCRIPT}" "$@"
EOF
}

# Rewritten only when the text differs (no needless writes on a re-run).
# The tests pass a destination; the installer uses the default.
# shellcheck disable=SC2120
write_cli_wrapper() {
    local dest="${1:-${CLI_BIN}}"
    cli_wrapper_text "${PANEL_LIB}/veiltrium.sh" > "${dest}.new"
    if cmp -s "${dest}.new" "${dest}"; then
        rm -f "${dest}.new"
    else
        chmod 755 "${dest}.new"
        mv -f "${dest}.new" "${dest}"
    fi
}

# The links of a client's details file: one per line (a standby link is a line of its own).
qr_links() {
    grep -E '^(hysteria2|vless|tt)://' "$1" 2>/dev/null | awk '!seen[$0]++' || true
}

# Terminal QR codes (the output carries secrets: terminal only, never a log).
qr_show() {
    local file="$1" link proto frag cap n=0
    command -v qrencode >/dev/null 2>&1 || die "qrencode is missing: run the installer once (bash $0) first."
    while IFS= read -r link; do
        [[ -n "${link}" ]] || continue
        case "${link}" in
            hysteria2://*) proto="Hysteria 2" ;;
            vless://*)     proto="VLESS Reality" ;;
            *)             proto="TrustTunnel" ;;
        esac
        frag=""; [[ "${link}" == *'#'* ]] && frag="${link##*#}"
        cap="${proto}${frag:+ (${frag})}"
        n=$(( n + 1 ))
        printf '\n%s\n' "${cap}"
        if ! printf '%s' "${link}" | qrencode -t ansiutf8; then
            printf '(this link is too long for a QR code: copy it from --show-client)\n'
        fi
    done < <(qr_links "${file}")
    (( n > 0 )) || die "no links found in ${file}."
    if (( AWG_ACTIVE )) && [[ -s "${file%.txt}.awg.conf" ]]; then
        printf '\nAmneziaWG 3.1 (full tunnel; direct RU routes require the separate file)\n'
        qrencode -t ansiutf8 < "${file%.txt}.awg.conf" || warn "Import the .awg.conf file instead."
    fi
    if [[ -s "${file%.txt}.sub" ]]; then
        printf '\nSubscription (base64)\n'
        if ! qrencode -t ansiutf8 < "${file%.txt}.sub"; then
            printf '(the subscription is too long for a QR code: copy it from %s)\n' "${file%.txt}.sub"
        fi
    fi
}
