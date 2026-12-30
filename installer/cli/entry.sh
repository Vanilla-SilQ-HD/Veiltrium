# Sourced (CI unit tests): functions only.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

trap 'die "command failed (line ${LINENO}): ${BASH_COMMAND}"' ERR
trap 'die "interrupted"' INT TERM
# A dropped interactive SSH session must not kill the install halfway through.
trap '' HUP

cleanup() {
    local rc=$? audit_result="ok"
    trap '' INT TERM
    if (( rc != 0 )); then
        audit_result="failed"
        if (( AUDIT_ROLLBACK == 1 || ${#TXN_OPEN[@]} > 0 )); then audit_result="rolled-back"; fi
    fi
    stop_pid "${CLIENT_PID}"
    stop_pid "${SERVER_PID}"
    stop_pid "${RU_PID}"
    if (( ${#TXN_OPEN[@]} )); then
        printf '    ! interrupted while changing %s: restoring the previous settings\n' "${TXN_OPEN[*]}"
        "${RECOVER_BIN}" --now || true
        if ! txn_pending; then systemctl stop "${WATCHDOG_UNIT}.timer" >/dev/null 2>&1 || true; fi
    fi
    if (( TRIAL_STARTING == 1 )); then trial_stop || true; fi
    if (( rc != 0 && CLIENT_FILES_STALE == 1 )); then
        printf '    ! the clients were changed, but their connection details were not rewritten:\n'
        printf '      run the installer again (bash %s) to rewrite %s and %s.\n' "$0" "${CLIENT_FILE}" "${CLIENT_FILES_DIR}"
    fi
    if (( rc != 0 && LIGHT == 0 && ${#CHANGES[@]} > 0 )); then
        printf '    ! the run stopped after these changes were made: %s\n' "${CHANGES[*]}"
        printf '      %s may be out of date: run the script again to rewrite it.\n' "${CLIENT_FILE}"
    fi
    if [[ -n "${AUDIT_ACTION}" ]]; then audit_append "${AUDIT_ACTION}" "${AUDIT_TARGET}" "${audit_result}"; fi
    [[ -n "${TMPD}" && -d "${TMPD}" ]] && rm -rf -- "${TMPD}"
    if [[ -n "${TEE_PID}" ]]; then
        exec 1>&- 2>&-
        wait "${TEE_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ---- Command line -----------------------------------------------------------
MODE="install"
CLIENT_ARG=""
IMPORT_FILE=""
EXPORT_FILE=""
NODE_IMPORT_FILE=""
TRIAL_SITES=""
JSON_OUT=""
AUDIT_N=50
SET_LIMIT=""; SET_EXPIRES=""; SET_RESET=""; RESULT_EXTRA="{}"
while (( $# )); do
    case "$1" in
        --diagnose) MODE="diagnose" ;;
        --dry-run) MODE="dry-run" ;;
        --reselect-reality) REALITY_RESELECT=1 ;;
        --import-mts) MODE="import-mts"; IMPORT_FILE="${2:-}"; [[ -n "${IMPORT_FILE}" ]] || die "--import-mts needs a file (or - for stdin)"; shift ;;
        --trial-reality) MODE="trial"; TRIAL_SITES="${2:-}"; [[ -n "${TRIAL_SITES}" ]] || die "--trial-reality needs site names"; shift ;;
        --trial-minutes) TRIAL_MINUTES="${2:-}"; shift ;;
        --trial-stop) MODE="trial-stop" ;;
        --json) JSON_OUT="${2:-}"; [[ -n "${JSON_OUT}" ]] || die "--json needs a file name"; shift ;;
        --add-client|--remove-client|--show-client|--reset-client|--qr|--set-client|--disable-client|--enable-client)
            MODE="${1#--}"; CLIENT_ARG="${2:-}"; [[ -n "${CLIENT_ARG}" ]] || die "$1 needs a client name"; shift ;;
        --subscribe|--subscription|--unsubscribe)
            MODE="${1#--}"; CLIENT_ARG="${2:-}"
            [[ "$CLIENT_ARG" =~ $CLIENT_RE ]] || die "$1 needs a valid client name"
            shift; SUB_FORMAT=""
            if [[ "$MODE" == subscribe ]]; then
                case "${2:-}" in singbox|happ|hiddify|hiddify-awg) SUB_FORMAT="$2"; shift ;; *) die "Use --subscribe NAME singbox|happ|hiddify|hiddify-awg" ;; esac
            fi ;;
        --refresh-feeds) MODE="refresh-feeds" ;;
        --enforce) MODE="enforce" ;;
        --limit)
            [[ -n "${2:-}" ]] || die "--limit needs a size (for example 50G, or none)"
            if [[ "$2" == "none" ]]; then SET_LIMIT="none"
            else SET_LIMIT="$(parse_size "$2")"
                [[ -n "${SET_LIMIT}" ]] || die "--limit: '$2' is not a size: whole bytes or a number with K, M, G or T (1G = 10^9), at most 10^15, or none."; fi
            shift ;;
        --expires)
            [[ -n "${2:-}" ]] || die "--expires needs a date YYYY-MM-DD (or none)"
            if [[ "$2" != "none" ]] && ! date_ok "$2"; then die "--expires: '$2' is not a date (YYYY-MM-DD, or none)."; fi
            SET_EXPIRES="$2"; shift ;;
        --reset)
            case "${2:-}" in none|daily|weekly|monthly) SET_RESET="$2" ;; *) die "--reset needs none, daily, weekly or monthly." ;; esac
            shift ;;
        --audit) MODE="audit"; if [[ "${2:-}" =~ ^[0-9]{1,5}$ ]]; then AUDIT_N="$2"; shift; fi ;;
        --uninstall) MODE="uninstall" ;;
        --list-clients) MODE="list-clients" ;;
        --status) MODE="status" ;;
        --standby-status|--standby-receipt) MODE="${1#--}" ;;
        --verify-standby) MODE="verify-standby"; CLIENT_ARG="${2:-}"; [[ -n "${CLIENT_ARG}" ]] || die "--verify-standby needs a signed receipt"; shift ;;
        --traffic) MODE="traffic" ;;
        --traffic-reset) MODE="traffic-reset" ;;
        --collect-traffic) MODE="collect-traffic" ;;   # internal: veiltrium-traffic.timer
        --check-russia) MODE="check-russia" ;;
        --watch) MODE="watch" ;;
        --test-alert) MODE="test-alert" ;;
        --check-update) MODE="check-update" ;;
        --update) MODE="update" ;;
        --panel-password) MODE="panel-password" ;;
        --export) MODE="export"; EXPORT_FILE="${2:-}"; [[ -n "${EXPORT_FILE}" ]] || die "--export needs a file name"; shift ;;
        --import) NODE_IMPORT_FILE="${2:-}"; [[ -n "${NODE_IMPORT_FILE}" ]] || die "--import needs the file made by --export"; shift ;;
        --helper) MODE="helper" ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
done
if [[ "${MODE}" == "reset-client" && "${CLIENT_ARG}" == "main" ]]; then
    die "the main client's credentials are the node's own: to replace them (and those of every added client) run  VT_RECONFIGURE=1 bash $0"
fi
case "${MODE}" in
    set-client|disable-client|enable-client)
        [[ "${CLIENT_ARG}" != "main" ]] || die "the main client has no limits and cannot be disabled; add a client for that (--add-client NAME)." ;;
esac
if [[ "${MODE}" == "set-client" ]]; then
    [[ -n "${SET_LIMIT}${SET_EXPIRES}${SET_RESET}" ]] || die "--set-client needs at least one of --limit SIZE|none, --expires YYYY-MM-DD|none, --reset none|daily|weekly|monthly."
elif [[ -n "${SET_LIMIT}${SET_EXPIRES}${SET_RESET}" ]]; then
    die "--limit, --expires and --reset belong to --set-client NAME."
fi
[[ "${REALITY_RESELECT}" == "0" || "${REALITY_RESELECT}" == "1" ]] || die "REALITY_RESELECT must be 0 or 1."
if [[ -n "${NODE_IMPORT_FILE}" ]]; then
    [[ "${MODE}" == "install" ]] || die "--import is an installation: it cannot be combined with another mode."
    [[ "${VT_RECONFIGURE}" != "1" ]] || die "--import keeps the secrets of the old node; it cannot be combined with VT_RECONFIGURE=1."
fi
[[ "${MTS_MAX_AGE_DAYS}" =~ ^[0-9]{1,3}$ ]] || die "MTS_MAX_AGE_DAYS must be a number of days."
if [[ "${MODE}" == "check-update" ]]; then LIGHT=1; update_check_main; exit 0; fi

# ---- Preliminary checks (before any changes) --------------------------------
[[ ${EUID} -eq 0 ]] || die "run as root (for example: sudo -i, then run again)."
alert_prepare

SCRIPT_PATH="$(readlink -f -- "$0" 2>/dev/null || true)"
if [[ -n "${SCRIPT_PATH}" && -f "${SCRIPT_PATH}" ]] && \
   ! grep -q '^# ==== VEILTRIUM END ====$' "${SCRIPT_PATH}"; then
    die "the script file is incomplete (truncated while pasting); paste the whole block again."
fi
# The panel's root helper: no lock here, the request it runs takes it.
if [[ "${MODE}" == "helper" ]]; then
    LIGHT=1
    helper_main
    exit 0
fi
# The traffic timer: its own lock only (never the installer lock), so it cannot hold up a change.
if [[ "${MODE}" == "collect-traffic" ]]; then
    LIGHT=1
    traffic_collect
    # a client over its quota or past its expiry (or back within it): the state change runs as a normal
    # maintenance mode under the installer lock, with a short wait (a busy lock: the next tick tries again)
    if enforce_needed && enforce_backoff_ok; then
        exec env VEILTRIUM_TIMER=1 VEILTRIUM_LOCK_WAIT=5 NEEDRESTART_SUSPEND=1 bash "${SCRIPT_PATH}" --enforce
    fi
    exit 0
fi

if [[ "${MODE}" == "update" ]]; then LIGHT=1; update_main; exit 0; fi

exec 9>/run/veiltrium.lock
if [[ "${MODE}" == "install" ]]; then
    flock -n 9 || die "the script is already running (perhaps a previous run is still going after a dropped connection); wait a couple of minutes and run it again."
elif [[ "${MODE}" == "watch" ]]; then
    # the timer's check: an install or a client change in progress restarts services on purpose
    flock -n 9 || exit 0
else
    # Maintenance modes are short: wait for a panel request or another command instead of failing.
    LOCK_WAIT="${VEILTRIUM_LOCK_WAIT:-90}"
    [[ "${LOCK_WAIT}" =~ ^[1-9][0-9]{0,2}$ ]] || LOCK_WAIT=90
    if ! flock -w "${LOCK_WAIT}" 9; then
        if [[ -n "${VEILTRIUM_TIMER:-}" ]]; then exit 0; fi
        DIE_CODE=75   # a busy lock, not a failure of the request
        die "the script is already running (an install, or a client change from the panel); wait for it to finish and try again."
    fi
fi
# Temp dirs of a run that was killed (they may hold client configs with keys): with the
# lock held, no other run is using them.
rm -rf /root/.veiltrium.* 2>/dev/null || true

# What goes into the audit log when this run ends (cleanup writes the line; the lock is ours).
case "${MODE}" in
    install)
        if [[ -n "${NODE_IMPORT_FILE}" ]]; then AUDIT_ACTION="import"; AUDIT_TARGET="${NODE_IMPORT_FILE##*/}"
        else AUDIT_ACTION="install"; fi ;;
    add-client|remove-client|reset-client|set-client|disable-client|enable-client) AUDIT_ACTION="${MODE}"; AUDIT_TARGET="${CLIENT_ARG}" ;;
    subscribe|unsubscribe) AUDIT_ACTION="$MODE"; AUDIT_TARGET="$CLIENT_ARG" ;;
    enforce) AUDIT_ACTION="enforce" ;;
    export) AUDIT_ACTION="export"; AUDIT_TARGET="${EXPORT_FILE##*/}" ;;
    panel-password|uninstall|traffic-reset|verify-standby) AUDIT_ACTION="${MODE}" ;;
esac
