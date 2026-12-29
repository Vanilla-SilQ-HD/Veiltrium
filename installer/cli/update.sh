# ---- Updates ----------------------------------------------------------------
UPD_REPO="Vanilla-SilQ-HD/Veiltrium"
UPD_TAG=""; UPD_ERR=""; UPD_DIR="/root"
# PEM public key for release signatures. The private key belongs only in GitHub Secrets.
UPDATE_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAqQ5wJ38n7SovPXIXsdv2
CelcLnDC5Dylhi4cMvgwZsmO62zH/UCFoVaPRtXWHmXhkPaCZxk89G0KbB4R0jv3
Neie5yEBzUkQtc8SmTxDYEZsaogQhRwu0nzX0/NK0O9sOes2CBdzFQmLPaedYS7r
Fp5EGYc37jjAMENEAeIznzls2hFv5x6si/pqThEyqvoVmohbO89CBJHbcqYkCk5c
ppCANSY5guoCKEO1NP7uWL0fUTemtKpp2tPsuCWOmG2q1uLqNzfiam373bijn0y9
J4su3cN4xrtedsl43G55XVjzVEj2CBuPRDsAyLWHpr+/x7AgBf4ey1pKZMG/mG9l
ZFArQEjSW/Lh1qKSxLiAzcbzIHnBIPSYEf1ThH+6tuwyb8hlxWr5in43SzVDOaAm
5ut8VYIAKR4M52CotdE/25qhdE5GAHDwYKEglRNIipZb73ZVgH38DQoSH43/0Zol
ikgE7xwspa0mzknIS2a6Oe9X9M88Y86L1Qf6W5a6iYGiRM152uloBYsPQiv0jWOe
xka4QixrKhFf0S2YiDaREo9bFwjvA1JhRhXRneEknNi4l4FsXxeXNVZcpPt0JRZp
0LWPxR0BWSXPgpO0Cm7efe6MLookTk+ARrnheTCqXhyZsFmnKInjBui+S1/2Eb80
tKufbRGjBbdKnjKKngsPdn0CAwEAAQ==
-----END PUBLIC KEY-----"

# A number to compare versions by: "2026-10-20.2" or "v2026.10.20.2" (no .N means 0); fails on other text.
ver_key() {
    local vs="${1#v}" y m d n
    vs="${vs//-/.}"
    [[ "${vs}" =~ ^([0-9]{4})\.([0-9]{2})\.([0-9]{2})(\.([0-9]{1,3}))?$ ]] || return 1
    y="${BASH_REMATCH[1]}"; m="${BASH_REMATCH[2]}"; d="${BASH_REMATCH[3]}"; n="${BASH_REMATCH[5]:-0}"
    printf '%d' $(( ((10#${y} * 100 + 10#${m}) * 100 + 10#${d}) * 1000 + 10#${n} ))
}
ver_to_tag() { local vs="${1#v}"; printf 'v%s' "${vs//-/.}"; }

# Installer release tags (vYYYY.MM.DD[.N]) found in an atom feed or the tags API (stdin); one per line.
update_tags_from_text() {
    { grep -oE '(/tag/|"name": ?")v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]{1,3})?"' || true; } | sed -E 's/.*(v[0-9.]+)"$/\1/'
    return 0
}
update_max_tag() {   # tags on stdin -> the newest
    local t k best="" bk=-1
    while read -r t; do
        k="$(ver_key "${t}")" || continue
        if (( k > bk )); then bk="${k}"; best="${t}"; fi
    done
    printf '%s' "${best}"
    return 0
}
# Sets UPD_TAG to the newest release tag; fails if no source answers.
update_latest() {
    local src txt tag
    UPD_TAG=""
    for src in "https://github.com/${UPD_REPO}/releases.atom" "https://github.com/${UPD_REPO}/tags.atom" \
               "https://api.github.com/repos/${UPD_REPO}/tags?per_page=100"; do
        txt="$(curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 10 --max-time 30 --max-filesize 2000000 "${src}" 2>/dev/null || true)"
        tag="$(printf '%s\n' "${txt}" | update_tags_from_text | update_max_tag)"
        if [[ -n "${tag}" ]]; then UPD_TAG="${tag}"; return 0; fi
    done
    return 1
}
# $1 = a downloaded script, $2 = its release tag, $3 = its detached OpenSSL signature.
update_verify() {
    local f="$1" tag="$2" sig="$3" line v
    local pub="${f}.pub"
    UPD_ERR=""
    if [[ ! -s "${f}" ]] || (( $(stat -c %s "${f}") > 5000000 )); then UPD_ERR="the download is empty or too big"; return 1; fi
    if [[ "$(head -n 1 "${f}")" != "#!/usr/bin/env bash" ]]; then UPD_ERR="the download is not a bash script"; return 1; fi
    if ! grep -q '^# ==== VEILTRIUM END ====$' "${f}"; then UPD_ERR="the download is incomplete"; return 1; fi
    line="$(grep -m1 '^SCRIPT_VERSION="' "${f}" || true)"
    if [[ ! "${line}" =~ ^SCRIPT_VERSION=\"([0-9.-]+)\"$ ]]; then UPD_ERR="the download has no SCRIPT_VERSION"; return 1; fi
    v="${BASH_REMATCH[1]}"
    if [[ "$(ver_to_tag "${v}")" != "${tag}" ]]; then UPD_ERR="the script says version ${v}, not ${tag#v}"; return 1; fi
    if ! bash -n "${f}" 2>/dev/null; then UPD_ERR="the download does not pass bash -n"; return 1; fi
    if [[ -z "${UPDATE_PUBLIC_KEY_PEM}" ]]; then
        UPD_ERR="release signing is not configured in this installer; set UPDATE_PUBLIC_KEY_PEM to the project's PEM public key"
        return 1
    fi
    if [[ ! -s "${sig}" ]]; then UPD_ERR="the detached release signature is missing or empty"; return 1; fi
    printf '%s\n' "${UPDATE_PUBLIC_KEY_PEM}" > "${pub}"
    if ! openssl dgst -sha256 -verify "${pub}" -signature "${sig}" "${f}" >/dev/null 2>&1; then
        rm -f -- "${pub}"
        UPD_ERR="the release signature is invalid"
        return 1
    fi
    rm -f -- "${pub}"
    return 0
}

update_check_main() {
    local cur_key new_key state="up_to_date"
    if [[ "${JSON_OUT}" == "-" ]]; then exec 8>&1 1>&2; fi
    update_latest || die "could not read the latest release of ${UPD_REPO} from GitHub (no network?)."
    cur_key="$(ver_key "${SCRIPT_VERSION}")"; new_key="$(ver_key "${UPD_TAG}")"
    if (( new_key > cur_key )); then
        state="update_available"
        printf 'New version %s available (installed: %s): run veiltrium --update (or bash %s --update)\n' "${UPD_TAG#v}" "${SCRIPT_VERSION}" "$0"
    else
        printf 'Up to date (%s; latest release %s)\n' "${SCRIPT_VERSION}" "${UPD_TAG#v}"
    fi
    if [[ -n "${JSON_OUT}" ]]; then
        printf '{"schema":"veiltrium-update/1","installed":"%s","latest":"%s","status":"%s"}\n' \
            "${SCRIPT_VERSION}" "${UPD_TAG#v}" "${state}" | json_emit
    fi
    return 0
}

update_main() {
    local f old ans="" cur_key new_key
    update_latest || die "could not read the latest release of ${UPD_REPO} from GitHub (no network?)."
    cur_key="$(ver_key "${SCRIPT_VERSION}")"; new_key="$(ver_key "${UPD_TAG}")"
    if (( new_key <= cur_key )); then
        printf 'Up to date (%s; latest release %s). Nothing to do.\n' "${SCRIPT_VERSION}" "${UPD_TAG#v}"
        return 0
    fi
    for old in "${UPD_DIR}"/veiltrium-update.*; do
        if [[ -f "${old}" && "$(readlink -f -- "${old}")" != "$(readlink -f -- "$0" 2>/dev/null || true)" ]]; then rm -f -- "${old}"; fi
    done
    f="$(mktemp --suffix=.sh "${UPD_DIR}/veiltrium-update.XXXXXX")"
    chmod 700 "${f}"
    if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 5000000 \
            -o "${f}" "https://github.com/${UPD_REPO}/releases/download/${UPD_TAG}/veiltrium.sh"; then
        rm -f -- "${f}"; die "could not download veiltrium.sh ${UPD_TAG} from GitHub."
    fi
    if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 --max-filesize 65536 \
            -o "${f}.sig" "https://github.com/${UPD_REPO}/releases/download/${UPD_TAG}/veiltrium.sh.sig"; then
        rm -f -- "${f}" "${f}.sig"; die "could not download the detached signature of veiltrium.sh ${UPD_TAG}."
    fi
    if ! update_verify "${f}" "${UPD_TAG}" "${f}.sig"; then rm -f -- "${f}" "${f}.sig"; die "refusing to update: ${UPD_ERR}."; fi
    printf 'Veiltrium %s -> %s (https://github.com/%s/releases/tag/%s)\n' "${SCRIPT_VERSION}" "${UPD_TAG#v}" "${UPD_REPO}" "${UPD_TAG}"
    printf 'The new script runs as a normal install: it keeps your keys, passwords and clients.\n'
    printf 'Trust: the OpenSSL signature of the release, verified with the public key pinned in this installer.\n'
    if [[ "${VT_YES:-0}" != "1" ]]; then
        printf 'Type yes to continue: ' >&2
        read -r ans < /dev/tty 2>/dev/null || ans=""
        if [[ "${ans}" != "yes" ]]; then
            rm -f -- "${f}" "${f}.sig"
            printf 'Cancelled (to run without a question: VT_YES=1).\n'
            return 0
        fi
    fi
    exec bash "${f}"
}
