# ---- Web panel: root helper and password ----------------------------------------
# The panel (an unprivileged service) sends one request per connection to a unix socket;
# systemd starts this script with --helper for it. Only these requests exist, with checked
# names; the reply is ::step / ::log lines, then ::json <document> and ::exit <code>.
helper_relay() {
    local l
    while IFS= read -r l; do
        l="$(printf '%s' "${l}" | sed 's/\x1b\[[0-9;]*m//g' || true)"
        case "${l}" in
            "::step "*) printf '%s\n' "${l}" 2>/dev/null || true ;;
            *) printf '::log %s\n' "${l}" 2>/dev/null || true ;;
        esac
    done
    return 0
}

helper_main() {
    local line="" verb arg="" d rc=0 wait=90
    local -a cargs=()
    trap '' PIPE     # the panel going away must not cut a change short: it runs to the end
    IFS= read -r -t 10 line || true
    line="${line%$'\r'}"
    verb="${line%% *}"
    if [[ "${line}" == *" "* ]]; then arg="${line#* }"; fi
    case "${verb}" in
        status|list-clients|check-russia|standby-status) [[ -z "${arg}" ]] || verb="" ;;
        verify-standby) [[ "${arg}" =~ ${STANDBY_RECEIPT_RE} ]] || verb="" ;;
        audit) [[ -z "${arg}" ]] || verb=""; arg=20 ;;
        subscribe)
            if [[ "$arg" =~ ^([a-z0-9][a-z0-9_-]{0,31})\ (singbox|happ|hiddify|hiddify-awg)$ ]]; then
                cargs=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")
            else verb=""; fi ;;
        subscription|unsubscribe|show-client) [[ "${arg}" == "main" || "${arg}" =~ ${CLIENT_RE} ]] || verb="" ;;
        add-client|remove-client|reset-client|disable-client|enable-client) [[ "${arg}" =~ ${CLIENT_RE} && "${arg}" != "main" ]] || verb="" ;;
        set-client)   # one line, checked as a whole: set-client NAME limit=<bytes|none> expires=<date|none> reset=<mode>
            if [[ "${line}" =~ ${HELPER_SET_RE} && "${BASH_REMATCH[1]}" != "main" ]]; then
                cargs=("${BASH_REMATCH[1]}" --limit "${BASH_REMATCH[2]}" --expires "${BASH_REMATCH[3]}" --reset "${BASH_REMATCH[4]}")
            else verb=""; fi ;;
        *) verb="" ;;
    esac
    if [[ -z "${verb}" ]]; then
        printf '::log ERROR: request refused\n::exit 2\n'
        return 0
    fi
    case "${verb}" in status|list-clients|show-client|check-russia|audit|standby-status|verify-standby) wait=10 ;; esac
    if (( ${#cargs[@]} == 0 )) && [[ -n "${arg}" ]]; then cargs=("${arg}"); fi
    d="$(mktemp -d /run/veiltrium-helper.XXXXXX 2>/dev/null || mktemp -d)"   # /run: root-only tmpfs; tests run without root
    # stdout (the JSON) to the file, stderr (human text, progress) through the relay
    # stdin is the socket: the child must never wait on it
    # PIPE is ignored here and would stay ignored in the child: restore its default
    { env --default-signal=PIPE VEILTRIUM_PROGRESS=1 VEILTRIUM_SOURCE=panel VEILTRIUM_LOCK_WAIT="${wait}" NEEDRESTART_SUSPEND=1 \
        bash "${SCRIPT_PATH}" "--${verb}" "${cargs[@]+"${cargs[@]}"}" --json - \
        2>&1 > "${d}/out" </dev/null || printf '%s' "$?" > "${d}/rc"; } | helper_relay
    rc="$(cat "${d}/rc" 2>/dev/null || echo 0)"
    printf '::json %s\n' "$(jq -c . "${d}/out" 2>/dev/null || echo null)" 2>/dev/null || true
    rm -rf "${d}"
    printf '::exit %s\n' "${rc}" 2>/dev/null || true
    return 0
}

# A new panel password: stored as a PBKDF2 hash for the panel, in plain text for root.
# Old sessions end (the panel restarts). $1 = server address for the instructions.
panel_new_password() {
    local pw
    pw="$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | cut -c1-24)"
    [[ ${#pw} -eq 24 ]] || die "could not generate a panel password."
    install -d -m 750 -o root -g veiltrium-panel "${PANEL_ETC}"
    install -m 640 -o root -g veiltrium-panel /dev/null "${PANEL_AUTH}.new"
    printf '%s\n' "${pw}" | "${PANEL_BIN}" hash-password > "${PANEL_AUTH}.new" || die "could not hash the panel password."
    mv -f "${PANEL_AUTH}.new" "${PANEL_AUTH}"
    panel_file_write "$1" "${pw}" "Veiltrium web panel ($(date '+%Y-%m-%d %H:%M %Z'))"
    systemctl try-restart veiltrium-panel.service >/dev/null 2>&1 || true
    return 0
}

# panel.txt: the password and both ways in. $1 = server address, $2 = password, $3 = the first line
# (when the password was set). Replaced only when the text changes.
panel_file_write() {
    install -d -m 700 "${VT_ROOT_DIR}"
    install -m 600 /dev/null "${PANEL_FILE}.new"
    {
        cat <<EOF
$3
Keep this secret.

Password: $2

The panel listens on 127.0.0.1 only: nothing new is open on the internet.
Open it through an SSH tunnel from your computer (PowerShell or a terminal):
  ssh -N -L ${PANEL_PORT}:127.0.0.1:${PANEL_PORT} root@$1
then in the browser:  http://localhost:${PANEL_PORT}/
EOF
        if [[ -n "${R_ADMIN_UUID}" && -n "${R_SITE}" ]] && panel_vpn_live; then
            cat <<EOF

Or through the VPN, without SSH (phone or computer):
1. Import this VLESS profile into a VPN app (v2rayN, Hiddify, NekoBox, sing-box) and connect with it.
   It is for you only: it opens the panel's page (the password is still asked) and is not a client's link.
  $(vless_link "${R_ADMIN_UUID}" "$1" "${LABEL}-panel")
2. While it is connected, open in the browser:  http://$1:${PANEL_PORT}/
   (Other profiles and the internet cannot reach this address: the port is not open.)
   Only with this profile connected: without it the browser goes to that address over the open
   network in plain HTTP, where anyone on the way could answer with a fake page. Never type the
   password into a page you opened without the profile.
Turn it off: PANEL_VPN=0 bash veiltrium.sh (turning it on again gives a new profile).
EOF
        fi
        printf 'New password (signs everybody out):  bash veiltrium.sh --panel-password\n'
    } > "${PANEL_FILE}.new"
    if cmp -s "${PANEL_FILE}.new" "${PANEL_FILE}"; then rm -f "${PANEL_FILE}.new"; else mv -f "${PANEL_FILE}.new" "${PANEL_FILE}"; fi
    return 0
}

# Does the installed panel accept the server's address as its host name (the VPN way works)?
panel_vpn_live() {
    grep -E '^ExecStart=.* --host [0-9.]+$' /etc/systemd/system/veiltrium-panel.service >/dev/null 2>&1
}

# Keeps panel.txt in step with the node (the VPN profile, the port) without a new password.
# $1 = server address. A file without the password line (deleted by hand) says how to get a new one.
panel_file_refresh() {
    local pw="" head=""
    if [[ -s "${PANEL_FILE}" ]]; then
        head="$(head -n 1 "${PANEL_FILE}")"
        pw="$(sed -n 's/^Password: \([A-Za-z0-9]\{12,256\}\)$/\1/p' "${PANEL_FILE}" | head -n 1 || true)"
    fi
    [[ "${head}" == "Veiltrium web panel ("*")" ]] || head="Veiltrium web panel"
    panel_file_write "$1" "${pw:-(not stored here; a new one: bash veiltrium.sh --panel-password)}" "${head}"
    return 0
}
