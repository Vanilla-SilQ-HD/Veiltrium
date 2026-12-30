# ---- Node name and added clients ----------------------------------------------
NAME_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,14}[A-Za-z0-9])?$'
CLIENT_RE='^[a-z0-9][a-z0-9_-]{0,31}$'
# The panel helper's whole line for --set-client (one regex for the line: name, bytes or none, date or none, mode).
HELPER_SET_RE='^set-client ([a-z0-9][a-z0-9_-]{0,31}) limit=(none|[0-9]{1,16}) expires=(none|[0-9]{4}-[0-9]{2}-[0-9]{2}) reset=(none|daily|weekly|monthly)$'

# The saved node name. Sets N_NAME (may be empty), N_SAVED (1: a choice was saved) and LABEL.
load_node_name() {
    N_NAME=""; N_SAVED=0; N_GLOBALPING=""; N_STANDBY=""; N_PANEL_VPN=""; N_RU_BYPASS=""
    if [[ -s "${NODE_ENV}" ]]; then
        # shellcheck disable=SC1090
        source "${NODE_ENV}"
        # a failed country lookup saves no name: it is tried again on the next run
        if grep -q '^N_NAME=' "${NODE_ENV}"; then N_SAVED=1; fi
    fi
    [[ -z "${N_NAME}" || "${N_NAME}" =~ ${NAME_RE} ]] || N_NAME=""
    LABEL="Veiltrium${N_NAME:+-${N_NAME}}"
    # GLOBALPING: explicit setting, else the saved one, else on
    if [[ -z "${GLOBALPING}" ]]; then GLOBALPING="${N_GLOBALPING:-1}"; fi
    [[ "${GLOBALPING}" == "0" || "${GLOBALPING}" == "1" ]] || GLOBALPING=1
    # PANEL_VPN: explicit setting, else the saved one, else on
    if [[ -z "${PANEL_VPN}" ]]; then PANEL_VPN="${N_PANEL_VPN:-1}"; fi
    [[ "${PANEL_VPN}" == "0" || "${PANEL_VPN}" == "1" ]] || PANEL_VPN=1
    if [[ -z "${RU_BYPASS}" ]]; then RU_BYPASS="${N_RU_BYPASS}"; fi
    # STANDBY_HOSTS: explicit setting ("none" clears), else the saved list, else none
    if [[ -n "${STANDBY_HOSTS}" ]]; then N_STANDBY="${STANDBY_HOSTS}"; fi
    standby_parse "${N_STANDBY}" || die "${STANDBY_ERR}"
    N_STANDBY="$(IFS=,; printf '%s' "${STANDBY[*]:-}")"
    return 0
}

# Parses a STANDBY_HOSTS list ("none" or empty = no standby servers). Sets STANDBY (array),
# or returns 1 with STANDBY_ERR. $2 = this server's address (optional, may not be a standby).
standby_parse() {
    local list="$1" h seen=","
    local -a items
    STANDBY=(); STANDBY_ERR=""
    list="${list// /}"
    if [[ -z "${list}" || "${list}" == "none" ]]; then return 0; fi
    IFS=, read -r -a items <<<"${list}"
    for h in "${items[@]}"; do
        if ! is_public_ipv4 "${h}"; then
            STANDBY_ERR="STANDBY_HOSTS: '${h}' is not a public IPv4 address (use a comma-separated list, or none)."
            STANDBY=(); return 1
        fi
        if [[ "${seen}" == *",${h},"* ]]; then STANDBY_ERR="STANDBY_HOSTS: ${h} is listed twice."; STANDBY=(); return 1; fi
        if [[ -n "${2:-}" && "${h}" == "$2" ]]; then
            STANDBY_ERR="STANDBY_HOSTS: ${h} is this server's own address."
            STANDBY=(); return 1
        fi
        seen+="${h},"
        STANDBY+=("${h}")
    done
    if (( ${#STANDBY[@]} > 3 )); then
        STANDBY_ERR="STANDBY_HOSTS: at most 3 standby servers (got ${#STANDBY[@]})."
        STANDBY=(); return 1
    fi
    return 0
}

# The server's country code as Cloudflare sees its address (e.g. PL); empty if unknown.
detect_country() {
    local cc
    cc="$(curl -4 -fsS --max-time 8 --max-filesize 4096 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null \
        | sed -n 's/^loc=\([A-Z][A-Z]\)$/\1/p' | head -n 1 || true)"
    case "${cc}" in XX|T1|"") cc="" ;; esac
    printf '%s' "${cc}"
    return 0
}

save_node_name() {   # $1 = 1: the name is a choice (explicit, detected or "none"); 0: lookup failed, keep trying
    install -d -m 700 "${SCANNER_DIR}"
    install -m 600 /dev/null "${NODE_ENV}.new"
    {
        printf '# veiltrium: node name in client apps (Veiltrium-<N_NAME>); checks from Russia (Globalping)\n'
        if [[ "${1:-1}" == "1" ]]; then printf 'N_NAME=%q\n' "${N_NAME}"; fi
        printf 'N_GLOBALPING=%q\n' "${GLOBALPING}"
        if [[ -n "${N_STANDBY}" ]]; then printf 'N_STANDBY=%q\n' "${N_STANDBY}"; fi
        printf 'N_PANEL_VPN=%q\n' "${PANEL_VPN:-1}"
        if [[ -n "${RU_BYPASS}" ]]; then printf 'N_RU_BYPASS=%q\n' "${RU_BYPASS}"; fi
    } > "${NODE_ENV}.new"
    mv -f "${NODE_ENV}.new" "${NODE_ENV}"
    LABEL="Veiltrium${N_NAME:+-${N_NAME}}"
}

# Added clients, sorted by name (C locale: the configs are the same text on every run).
# Sets CL_NAMES, CL_UUID, CL_HPASS, CL_TPASS, CL_CREATED and the limit arrays (CL_LIMIT ...).
# A damaged file stops the run.
load_clients() {
    local f C_NAME C_UUID C_HY2_PASS C_TT_PASS C_CREATED C_LIMIT C_EXPIRES C_RESET C_STATE C_REASON
    CL_NAMES=(); CL_UUID=(); CL_HPASS=(); CL_TPASS=(); CL_CREATED=()
    CL_LIMIT=(); CL_EXPIRES=(); CL_RESET=(); CL_STATE=(); CL_REASON=()
    [[ -d "${CLIENTS_DIR}" ]] || return 0
    while IFS= read -r f; do
        [[ -f "${f}" ]] || continue
        C_NAME=""; C_UUID=""; C_HY2_PASS=""; C_TT_PASS=""; C_CREATED=""
        C_LIMIT=""; C_EXPIRES=""; C_RESET=""; C_STATE=""; C_REASON=""
        # shellcheck disable=SC1090
        source "${f}"
        if [[ "${C_NAME}.env" != "${f##*/}" || ! "${C_NAME}" =~ ${CLIENT_RE} || "${C_NAME}" == "main" || \
              ! "${C_UUID}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ || \
              ! "${C_HY2_PASS}" =~ ^[0-9a-f]{48}$ || ! "${C_TT_PASS}" =~ ^[0-9a-f]{48}$ ]] || \
           ! client_limit_fields_ok "${C_LIMIT}" "${C_EXPIRES}" "${C_RESET}" "${C_STATE}" "${C_REASON}"; then
            die "the client file ${f} is damaged; nothing was changed. Fix or delete it, then run again."
        fi
        CL_NAMES+=("${C_NAME}"); CL_UUID+=("${C_UUID}"); CL_HPASS+=("${C_HY2_PASS}")
        CL_TPASS+=("${C_TT_PASS}"); CL_CREATED+=("${C_CREATED:-?}")
        CL_LIMIT+=("${C_LIMIT}"); CL_EXPIRES+=("${C_EXPIRES}"); CL_RESET+=("${C_RESET:-none}")
        CL_STATE+=("${C_STATE:-active}")
        if [[ "${C_STATE}" == "disabled" ]]; then CL_REASON+=("${C_REASON:-manual}"); else CL_REASON+=(""); fi
    done < <(printf '%s\n' "${CLIENTS_DIR}"/*.env | LC_ALL=C sort)
    return 0
}

# $1 = file, then name, UUID, Hysteria password, TrustTunnel password, created and, optional,
# limit (bytes), expires (date), reset, state, reason. A key is written only when it is set, so
# a client without limits gets exactly the file earlier versions wrote.
write_client_env() {
    install -m 600 /dev/null "$1.new"
    {
        printf 'C_NAME=%q\nC_UUID=%q\nC_HY2_PASS=%q\nC_TT_PASS=%q\nC_CREATED=%q\n' "$2" "$3" "$4" "$5" "$6"
        if [[ -n "${7:-}" && "${7}" != "0" ]]; then printf 'C_LIMIT=%q\n' "$7"; fi
        if [[ -n "${8:-}" ]]; then printf 'C_EXPIRES=%q\n' "$8"; fi
        if [[ -n "${9:-}" && "${9}" != "none" ]]; then printf 'C_RESET=%q\n' "$9"; fi
        if [[ "${10:-}" == "disabled" ]]; then printf 'C_STATE=disabled\nC_REASON=%q\n' "${11:-manual}"; fi
    } > "$1.new"
    mv -f "$1.new" "$1"
}

# A real calendar date, YYYY-MM-DD.
date_ok() {
    [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || return 1
    [[ "$(date -u -d "$1" +%F 2>/dev/null || true)" == "$1" ]]
}

# Are the optional limit fields of a client file valid? (limit, expires, reset, state, reason)
client_limit_fields_ok() {
    local l="$1" e="$2" r="$3" s="$4" w="$5"
    if [[ -n "${l}" ]]; then
        [[ "${l}" =~ ^[1-9][0-9]{0,15}$ ]] && (( 10#${l} <= CLIENT_LIMIT_MAX )) || return 1
    fi
    if [[ -n "${e}" ]]; then date_ok "${e}" || return 1; fi
    case "${r}" in ""|none|daily|weekly|monthly) ;; *) return 1 ;; esac
    case "${s}" in ""|active|disabled) ;; *) return 1 ;; esac
    case "${w}" in ""|manual|quota|expired) ;; *) return 1 ;; esac
    return 0
}

# Rewrites the file of the added client at index $1 with its own credentials, but a new
# state ($2, $3 = reason) and/or new limits ($4 limit, $5 expires, $6 reset; "-" keeps the current).
# $7 = the target file.
write_client_env_i() {
    local i="$1" st="$2" rs="$3" lim="$4" ex="$5" rst="$6"
    [[ "${lim}" != "-" ]] || lim="${CL_LIMIT[i]}"
    [[ "${ex}" != "-" ]] || ex="${CL_EXPIRES[i]}"
    [[ "${rst}" != "-" ]] || rst="${CL_RESET[i]}"
    write_client_env "$7" "${CL_NAMES[i]}" "${CL_UUID[i]}" "${CL_HPASS[i]}" "${CL_TPASS[i]}" "${CL_CREATED[i]}" \
        "${lim}" "${ex}" "${rst}" "${st}" "${rs}"
}

# VT_RECONFIGURE=1: the added clients get new secrets too (names, dates, limits and state stay).
renew_client_secrets() {
    local i
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        write_client_env "${CLIENTS_DIR}/${CL_NAMES[i]}.env" "${CL_NAMES[i]}" "$(cat /proc/sys/kernel/random/uuid)" \
            "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "${CL_CREATED[i]}" \
            "${CL_LIMIT[i]}" "${CL_EXPIRES[i]}" "${CL_RESET[i]}" "${CL_STATE[i]}" "${CL_REASON[i]}"
    done
    load_clients
    return 0
}

# Number of added clients without reading them (a damaged file must not stop --diagnose).
count_clients() {
    local f n=0
    for f in "${CLIENTS_DIR}"/*.env; do
        if [[ -f "${f}" ]]; then n=$((n + 1)); fi
    done
    printf '%s' "${n}"
}

client_index() {   # $1 = name -> prints the index in CL_NAMES, or nothing
    local i
    for (( i = 0; i < ${#CL_NAMES[@]}; i++ )); do
        if [[ "${CL_NAMES[i]}" == "$1" ]]; then printf '%s' "${i}"; return 0; fi
    done
    return 0
}
