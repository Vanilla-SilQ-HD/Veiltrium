# ---- Updates ----------------------------------------------------------------
UPD_REPO="Vanilla-SilQ-HD/Veiltrium"
UPD_TAG=""; UPD_FILE=""; UPD_ERR=""; UPD_DIR="/root"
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

# A tag starts release CI. Only published installer releases with all three uploads qualify.
update_candidates() {
    curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 \
        --connect-timeout 10 --max-time 30 --max-filesize 2000000 \
        "https://api.github.com/repos/${UPD_REPO}/releases?per_page=100" |
        jq -rs '
            select(length == 1 and (.[0] | type == "array")) | .[0][]
            | select(.draft == false and .prerelease == false and (.published_at | strings | length > 0))
            | select(.assets | type == "array")
            | select((["veiltrium.sh", "veiltrium.sh.sig", "SHA256SUMS"] -
                [.assets[] | select(.state == "uploaded" and (.size | numbers | . > 0)) | .name]) == [])
            | .tag_name | strings | select(test("^v[0-9]{4}\\.[0-9]{2}\\.[0-9]{2}(\\.[0-9]{1,3})?\\z"))
        ' | sort -Vru
}

# GitHub can list an upload before its public download URL works.
update_download() {
    local tag="$1" name limit code
    for name in SHA256SUMS veiltrium.sh.sig veiltrium.sh; do
        limit=65536
        if [[ "${name}" == veiltrium.sh ]]; then limit=5000000; fi
        if ! code="$(curl -q -fsL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 \
                --connect-timeout 10 --max-time 120 --max-filesize "${limit}" \
                -o "${TMPD}/${name}" -w '%{http_code}' \
                "https://github.com/${UPD_REPO}/releases/download/${tag}/${name}")"; then
            if [[ "${code}" == 404 || "${code}" == 410 ]]; then return 1; fi
            die "could not download ${name} for ${tag} from GitHub (HTTP ${code})."
        fi
        [[ "${code}" == 200 && -s "${TMPD}/${name}" ]] || return 1
    done
    # Match the release workflow exactly. Never interpret paths supplied by the manifest.
    (cd -- "${TMPD}" && sha256sum veiltrium.sh veiltrium.sh.sig | cmp -s - SHA256SUMS) ||
        die "refusing to update: SHA256SUMS does not match the files for ${tag}."
    update_verify "${TMPD}/veiltrium.sh" "${tag}" "${TMPD}/veiltrium.sh.sig" ||
        die "refusing to update: ${UPD_ERR}."
}

# Both commands use the same verified file. The EXIT trap removes the private staging directory.
update_latest() {
    local candidates tag current
    UPD_TAG=""; UPD_FILE=""
    command -v jq >/dev/null || die "jq is required to check GitHub releases."
    candidates="$(update_candidates)" || die "could not read published releases of ${UPD_REPO} from GitHub."
    current="$(ver_key "${SCRIPT_VERSION}")"
    while read -r tag; do
        [[ -n "${tag}" ]] || continue
        if (( $(ver_key "${tag}") > current )); then
            if [[ -z "${TMPD}" ]]; then TMPD="$(mktemp -d "$1/veiltrium-release.XXXXXXXX")"; fi
            update_download "${tag}" || continue
            UPD_FILE="${TMPD}/veiltrium.sh"
        fi
        UPD_TAG="${tag}"
        return 0
    done <<< "${candidates}"
    die "no complete installer release of ${UPD_REPO} is available on GitHub."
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
    local state="up_to_date"
    if [[ "${JSON_OUT}" == "-" ]]; then exec 8>&1 1>&2; fi
    update_latest "${TMPDIR:-/tmp}"
    if [[ -n "${UPD_FILE}" ]]; then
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
    local f old ans=""
    update_latest "${UPD_DIR}"
    if [[ -z "${UPD_FILE}" ]]; then
        printf 'Up to date (%s; latest release %s). Nothing to do.\n' "${SCRIPT_VERSION}" "${UPD_TAG#v}"
        return 0
    fi
    printf 'Veiltrium %s -> %s (https://github.com/%s/releases/tag/%s)\n' "${SCRIPT_VERSION}" "${UPD_TAG#v}" "${UPD_REPO}" "${UPD_TAG}"
    printf 'The new script runs as a normal install: it keeps your keys, passwords and clients.\n'
    printf 'Trust: the OpenSSL signature of the release, verified with the public key pinned in this installer.\n'
    if [[ "${VT_YES:-0}" != "1" ]]; then
        printf 'Type yes to continue: ' >&2
        read -r ans < /dev/tty 2>/dev/null || ans=""
        if [[ "${ans}" != "yes" ]]; then
            printf 'Cancelled (to run without a question: VT_YES=1).\n'
            return 0
        fi
    fi
    for old in "${UPD_DIR}"/veiltrium-update.*; do
        if [[ -f "${old}" && "$(readlink -f -- "${old}")" != "$(readlink -f -- "$0" 2>/dev/null || true)" ]]; then rm -f -- "${old}"; fi
    done
    f="$(mktemp --suffix=.sh "${UPD_DIR}/veiltrium-update.XXXXXX")"
    chmod 700 "${UPD_FILE}"
    mv -fT -- "${UPD_FILE}" "${f}"
    rm -rf -- "${TMPD}"
    TMPD=""
    exec bash "${f}"
}
