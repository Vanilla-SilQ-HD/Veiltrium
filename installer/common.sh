# ---- Output -----------------------------------------------------------------
# Project identification for people (terminal and install log only; never written
# into a server config). Client apps show the node as "Veiltrium-<NODE_NAME>" (LABEL).
banner() {
    printf '\nVeiltrium %s\nSecure Multi-Protocol VPN Deployment\nHysteria2 | VLESS Reality | TrustTunnel | AmneziaWG\n' "${SCRIPT_VERSION}"
}
LIGHT=0   # 1 in the maintenance modes: no install log
step() { printf '\n\033[1;36m[%s/%s] %s\033[0m\n' "$1" "${TOTAL_STEPS}" "$2"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    \033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m!\033[0m %s\n' "$*"; }
die()  {
    trap - ERR
    printf '\n\033[1;31m✖ ERROR: %s\033[0m\n' "$*" >&2
    if (( LIGHT == 0 )); then printf '  Full log: %s\n' "${LOG_FILE}" >&2; fi
    exit "${DIE_CODE:-1}"
}

DIE_CODE=""
TMPD=""
TEE_PID=""
CLIENT_PID=""
SERVER_PID=""
RU_PID=""
TXN_OPEN=()
TRIAL_STARTING=0
CLIENT_FILES_STALE=0
CHANGES=(); LINKS_CHANGED=(); ROLLBACKS=()
HAVE_PSP=0
# Added clients (sorted by name; see load_clients). The first client, "main", keeps
# the credentials in the protocol state files.
CL_NAMES=(); CL_UUID=(); CL_HPASS=(); CL_TPASS=(); CL_CREATED=()
# Optional limits of an added client: bytes per period ("" = none), last day (UTC, "" = never),
# period reset (none|daily|weekly|monthly), state (active|disabled) and why (manual|quota|expired).
CL_LIMIT=(); CL_EXPIRES=(); CL_RESET=(); CL_STATE=(); CL_REASON=()
CLIENT_LIMIT_MAX=1000000000000000
H_AUTH=""; HY2_AUTH_MAIN=""
# Loopback statistics endpoints of the proxies (traffic counters); empty on a node from before them.
H_STATS_PORT=""; H_STATS_SECRET=""; R_STATS_PORT=""; T_STATS_PORT=""
# The panel's VLESS profile (PANEL_VPN=1): its own UUID, only in the production config; empty = off.
R_ADMIN_UUID=""
PANEL_VPN_EMAIL="@panel"                       # never a client name (CLIENT_RE): the routing and statistics key
PANEL_VPN_SRC="127.0.0.2"                      # the source address of Xray's way to the panel (the firewall's key)
N_NAME=""; LABEL="Veiltrium"
N_STANDBY=""; STANDBY=(); STANDBY_ERR=""

# ---- Helpers ----------------------------------------------------------------
fetch() {
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 3 \
        --connect-timeout 15 --max-time 300 -o "$2" "$1"
}
sha_ok() { printf '%s  %s\n' "$2" "$1" | sha256sum -c --status -; }

# Value for a single-quoted YAML string
yaml_sq() { local q="'"; local s="${1//${q}/${q}${q}}"; printf "'%s'" "${s}"; }
# Value for a JSON string (without the quotes)
json_escape() { local s="${1//\\/\\\\}"; s="${s//\"/\\\"}"; printf '%s' "${s}"; }
url_encode() {
    local LC_ALL=C raw="$1" out="" ch i
    for (( i = 0; i < ${#raw}; i++ )); do
        ch="${raw:i:1}"
        case "${ch}" in
            [a-zA-Z0-9.~_-]) out+="${ch}" ;;
            *) printf -v out '%s%%%02X' "${out}" "'${ch}" ;;
        esac
    done
    printf '%s' "${out}"
}

ms() { awk -v t="${1:-0}" 'BEGIN { printf "%d", t * 1000 + 0.5 }'; }
median() {
    printf '%s\n' "$@" | sort -n | awk '{ a[NR] = $1 }
        END { if (NR == 0) print 0; else if (NR % 2) print a[(NR + 1) / 2]; else printf "%d\n", (a[NR / 2] + a[NR / 2 + 1]) / 2 }'
}

is_public_ipv4() {
    local o='(0|[1-9][0-9]{0,2})'
    [[ "$1" =~ ^${o}\.${o}\.${o}\.${o}$ ]] || return 1
    local a=$((10#${BASH_REMATCH[1]})) b=$((10#${BASH_REMATCH[2]})) \
          c=$((10#${BASH_REMATCH[3]})) d=$((10#${BASH_REMATCH[4]}))
    (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
    (( a != 0 && a != 10 && a != 127 && a < 224 )) || return 1
    (( a != 100 || b < 64 || b > 127 )) || return 1
    (( a != 169 || b != 254 )) || return 1
    (( a != 172 || b < 16 || b > 31 )) || return 1
    (( a != 192 || b != 168 )) || return 1
    (( a != 198 || (b != 18 && b != 19) )) || return 1
    return 0
}

# The server's public IPv4: the source address of the default route; an external
# lookup only if the server sits behind NAT. Prints nothing if nothing was found.
detect_public_ip() {
    local local_ip ext_ip
    local_ip="$(ip -4 route get 1.1.1.1 2>/dev/null \
        | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}' || true)"
    if is_public_ipv4 "${local_ip}"; then printf '%s' "${local_ip}"; return 0; fi
    ext_ip="$(curl -4 -fsS --max-time 8 --max-filesize 64 https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
    if is_public_ipv4 "${ext_ip}"; then printf '%s' "${ext_ip}"; return 0; fi
    printf '%s' "${local_ip}"
}

detect_ssh_ports() {
    local p
    local -a found=()
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        found+=("$(awk '{print $4}' <<<"${SSH_CONNECTION}")")
    fi
    if command -v sshd >/dev/null 2>&1; then
        while read -r p; do found+=("${p}"); done < <(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' || true)
    fi
    while read -r p; do found+=("${p}"); done < <(systemctl show ssh.socket -p Listen --value 2>/dev/null \
        | grep -oE ':[0-9]+ \(Stream\)' | grep -oE '[0-9]+' || true)
    while read -r p; do found+=("${p}"); done < <(ss -Htlnp 2>/dev/null \
        | awk '/"sshd/ {n = split($4, a, ":"); print a[n]}' || true)
    SSH_PORTS=()
    for p in "${found[@]}"; do
        [[ "${p}" =~ ^[0-9]{1,5}$ ]] || continue
        (( p >= 1 && p <= 65535 )) || continue
        [[ " ${SSH_PORTS[*]} " == *" ${p} "* ]] || SSH_PORTS+=("${p}")
    done
    if (( ${#SSH_PORTS[@]} == 0 )); then
        warn "Could not detect the SSH port; keeping the standard port 22 open."
        SSH_PORTS=(22)
    fi
}

DOMAIN_RE='^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
URL_RE='^https?://[^[:space:]'\''"]+$'
