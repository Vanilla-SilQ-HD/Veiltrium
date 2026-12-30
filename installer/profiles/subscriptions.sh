# ---- Per-device HTTPS subscriptions -----------------------------------------
# All mutations run under the existing installer lock. Keep bearer tokens in
# root-only files. The HTTPS UID can read published snapshots by digest only.
feed_config() {
    local domain="" port="" cert="" key="" feed_extra=""
    SUB_ACTIVE=0; FEED_MOVE=0
    if [[ "$SUB_DOMAIN" == none ]]; then return 0; fi
    if [[ -f "$SUB_CONFIG" ]]; then
        read -r domain port cert key feed_extra < "$SUB_CONFIG" || die "Cannot read subscription settings."
        [[ -z "$feed_extra" ]] || die "Invalid subscription settings."
    fi
    SUB_DOMAIN="${SUB_DOMAIN:-$domain}"
    if [[ -z "$SUB_DOMAIN" && -z "$SUB_PORT$SUB_CERT$SUB_KEY" ]]; then return 0; fi
    [[ "$SUB_DOMAIN" =~ $DOMAIN_RE && ${#SUB_DOMAIN} -le 253 ]] || die "SUB_DOMAIN requires a DNS name, without scheme or path."
    SUB_DOMAIN="${SUB_DOMAIN,,}"
    if [[ "$domain" != "$SUB_DOMAIN" ]]; then cert=""; key=""; fi
    SUB_PORT="${SUB_PORT:-${port:-9443}}"
    [[ "$SUB_PORT" =~ ^[1-9][0-9]{3,4}$ ]] && (( SUB_PORT >= 1024 && SUB_PORT <= 65535 )) ||
        die "SUB_PORT must be 1024-65535."
    SUB_CERT="${SUB_CERT:-${cert:-/etc/letsencrypt/live/$SUB_DOMAIN/fullchain.pem}}"
    SUB_KEY="${SUB_KEY:-${key:-/etc/letsencrypt/live/$SUB_DOMAIN/privkey.pem}}"
    local file
    for file in "$SUB_CERT" "$SUB_KEY"; do
        [[ "$file" =~ ^/[a-zA-Z0-9/_.-]+$ && "$file" != *..* ]] || die "Invalid subscription TLS path."
    done
    SUB_ACTIVE=1
    if [[ -n "$domain" && "$domain:$port" != "$SUB_DOMAIN:$SUB_PORT" ]]; then FEED_MOVE=1; fi
}

feed_check_tls() {
    [[ -s "$SUB_CERT" && -s "$SUB_KEY" ]] || die "Provide a trusted full chain and private key with SUB_CERT and SUB_KEY."
    [[ "$(stat -Lc %u "$SUB_KEY")" == 0 && "$(stat -Lc %a "$SUB_KEY")" =~ ^[46]00$ ]] ||
        die "The subscription TLS key must belong to root and be mode 0600 or 0400."
    "$1" feed-check "$SUB_DOMAIN" "$SUB_CERT" "$SUB_KEY" || die "Invalid subscription TLS credentials."
}

# LoadCredential takes a snapshot at service start. Only restart for changed
# credentials, unit or executable, and only after a successful TLS check.
feed_reload_tls() {
    local state="$SCANNER_DIR/feeds.sha256" sum code
    sum="$(sha256sum "$SUB_CERT" "$NODE_BIN" /etc/systemd/system/veiltrium-feeds.service | sha256sum | cut -d' ' -f1)"
    if [[ ! -s "$state" || "$(< "$state")" != "$sum" ]] || ! systemctl is-active --quiet veiltrium-feeds.service; then
        systemctl restart veiltrium-feeds.service
        # Probe only the local TLS listener. No client token ever leaves the registry.
        code="$(curl -q --noproxy '*' --resolve "$SUB_DOMAIN:$SUB_PORT:127.0.0.1" --silent \
            --retry 4 --retry-connrefused --retry-delay 1 --max-time 5 -o /dev/null -w '%{http_code}' \
            "https://$SUB_DOMAIN:$SUB_PORT/")" && [[ "$code" == 404 ]] && systemctl is-active --quiet veiltrium-feeds.service ||
            die "Local subscription TLS check failed."
        write_if_changed "$state" "$sum" $'\n'
    fi
}

feed_digest() {
    printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

feed_load() {
    local feed_extra=""
    FEED_TOKEN=""; FEED_KIND=""; FEED_FILE=""
    [[ "$1" =~ $CLIENT_RE ]] || die "Invalid subscription client."
    [[ -f "$SUB_GRANTS/$1" ]] || return 1
    read -r FEED_TOKEN FEED_KIND feed_extra < "$SUB_GRANTS/$1" || die "Invalid subscription grant."
    [[ "$FEED_TOKEN" =~ ^[a-f0-9]{64}$ && -z "$feed_extra" ]] || die "Invalid subscription grant."
    case "$FEED_KIND" in singbox|happ|hiddify|hiddify-awg) ;; *) die "Unknown subscription format." ;; esac
    FEED_FILE="$SUB_DIR/$(feed_digest "$FEED_TOKEN")"
}

feed_drop() {
    if feed_load "$1"; then
        rm -f -- "$FEED_FILE" "$SUB_GRANTS/$1"
    fi
}

feed_clear() {
    local f
    for f in "$SUB_DIR"/* "$SUB_DIR"/.profile.*; do
        [[ -f "$f" && "${f##*/}" =~ ^([a-f0-9]{64}|\.profile\.[a-zA-Z0-9]{8})$ ]] || continue
        rm -f -- "$f"
    done
    for f in "$SUB_GRANTS"/* "$SUB_GRANTS"/.*.new; do
        [[ -f "$f" ]] || continue
        [[ "${f##*/}" =~ $CLIENT_RE || "${f##*/}" =~ ^\.[a-z0-9][a-z0-9_-]{0,31}\.new$ ]] || continue
        rm -f -- "$f"
    done
}

# Render only the selected app's credentials. A missing pin cannot silently
# degrade a Hysteria profile into ordinary insecure TLS.
feed_render() {
    local name="$1" kind="$2" base="$TMPD/feed" date=""
    : > "$base.fallback" || return 1
    case "$kind" in
        singbox)
            [[ "$PK_SHA" =~ ^[A-Za-z0-9+/]{43}=$ ]] || return 1
            client_singbox_full_json "$name" > "$base.full" || return 1
            if (( RU_READY )) && [[ -n "$RU_DATE" ]]; then
                singbox_routes < "$base.full" > "$base.body" || return 1
                cp "$base.full" "$base.fallback" || return 1
                date="$RU_DATE"
            else
                cp "$base.full" "$base.body" || return 1
            fi ;;
        happ|hiddify)
            [[ -n "$R_SITE" && -n "$R_PUB" && -n "$R_SID" ]] || return 1
            client_vless_links "$name" > "$base.links" || return 1
            if [[ "$kind" == happ ]]; then
                happ_profile "$RU_BYPASS" "$name" > "$base.body" || return 1
            else
                cp "$base.links" "$base.body" || return 1
            fi ;;
        hiddify-awg)
            (( AWG_ACTIVE )) || return 1
            "$NODE_BIN" profile "$AWG_STATE" "$name" "$HOST" > "$base.conf" || return 1
            printf 'awg://' > "$base.body" || return 1
            base64 -w0 < "$base.conf" >> "$base.body" || return 1 ;;
        *) return 1 ;;
    esac
    jq -ecn --arg format "$kind" --arg date "$date" --rawfile body "$base.body" --rawfile fallback "$base.fallback" '
        select(($body|length)>0) | {format:$format, date:$date, body:$body, fallback:$fallback}' > "$base.json" || return 1
    [[ -s "$base.json" ]] && (( $(stat -c %s "$base.json") <= 3145728 ))
}

# Happ loads its own GeoIP data. Sending the full policy also clears an older
# direct rule when the operator switches the node back to a full tunnel.
happ_profile() {
    local data
    data="$(jq -cn --arg direct "$1" --arg name "Veiltrium-$SUB_DOMAIN-$2" '
        {Name:$name,GlobalProxy:"true",DomainStrategy:"IPIfNonMatch",
         DirectSites:(if $direct=="1" then ["domain:ru","domain:xn--p1ai","domain:xn--80adxhks"] else [] end),
         DirectIp:(if $direct=="1" then ["geoip:ru"] else [] end)}
        | @base64' -r)" || return 1
    printf 'happ://routing/onadd/%s\n' "$data" || return 1
    cat "$TMPD/feed.links"
}

feed_publish() {
    local dest="$1" temp
    if cmp -s "$TMPD/feed.json" "$dest"; then return 0; fi
    temp="$(mktemp "$SUB_DIR/.profile.XXXXXXXX")"
    if ! install -m 640 -g "$SUB_GROUP" "$TMPD/feed.json" "$temp" || ! mv -fT "$temp" "$dest"; then
        rm -f -- "$temp" "$dest"
        die "Could not publish the subscription."
    fi
}

feed_active_client() {
    [[ "$1" == main || -n "$(client_index "$1")" ]] && ! client_is_disabled "$1"
}

feed_refresh() {
    local name="$1"
    if (( SUB_ACTIVE )) && feed_load "$name"; then
        if ! feed_active_client "$name"; then feed_drop "$name"; return 0; fi
        if ! feed_render "$name" "$FEED_KIND"; then
            rm -f -- "$FEED_FILE"
            warn "Subscription for $name is unavailable. Check the selected protocol."
            return 0
        fi
        feed_publish "$FEED_FILE"
    fi
}

feed_refresh_all() {
    local f
    (( SUB_ACTIVE )) || return 0
    for f in "$SUB_GRANTS"/*; do
        [[ -f "$f" ]] || continue
        feed_refresh "${f##*/}"
    done
}

feed_status() {
    local name="$1" kind="" available=false ready=false
    if (( !SUB_ACTIVE )); then printf 'null\n'; return 0; fi
    if feed_load "$name"; then
        kind="$FEED_KIND"
        if [[ -s "$FEED_FILE" ]]; then available=true; fi
    fi
    if systemctl is-active --quiet veiltrium-feeds.service; then ready=true; fi
    jq -nc --arg format "$kind" --argjson ready "$ready" --argjson available "$available" \
        '{format:$format,ready:$ready,available:$available}'
}

feed_command() {
    local name="$1" action="$2" kind="$3" url="" link="" result token digest
    [[ "$name" =~ $CLIENT_RE ]] || die "Invalid subscription client."
    if [[ "$action" == unsubscribe ]]; then
        feed_drop "$name"
        result='{"ok":true,"format":"","available":false}'
    else
        (( SUB_ACTIVE )) || die "Set SUB_DOMAIN and install a trusted certificate first."
        feed_active_client "$name" || die "An active client is required."
        systemctl is-active --quiet veiltrium-feeds.service || die "The subscription service is not running."
        if [[ "$action" == subscribe ]]; then
            feed_render "$name" "$kind" || die "Unavailable subscription. Choose singbox, happ, hiddify or hiddify-awg with the corresponding protocol enabled."
            token="$(openssl rand -hex 32)"
            [[ "$token" =~ ^[a-f0-9]{64}$ ]] || die "Could not issue a subscription token."
            digest="$(feed_digest "$token")"
            install -m 600 /dev/null "$SUB_GRANTS/.$name.new"
            printf '%s %s\n' "$token" "$kind" > "$SUB_GRANTS/.$name.new"
            feed_drop "$name"
            mv -fT "$SUB_GRANTS/.$name.new" "$SUB_GRANTS/$name"
            feed_publish "$SUB_DIR/$digest"
        fi
        feed_load "$name" && [[ -s "$FEED_FILE" ]] || die "No active subscription for this client."
        url="https://$SUB_DOMAIN:$SUB_PORT/s/$FEED_TOKEN"
        case "$FEED_KIND" in
            singbox) link="sing-box://import-remote-profile?url=$(url_encode "$url")#Veiltrium-$name" ;;
            happ) link="$url" ;;
            hiddify*) link="hiddify://import/$url#Veiltrium-$name" ;;
        esac
        result="$(jq -nc --arg format "$FEED_KIND" --rawfile url <(printf %s "$url") --rawfile link <(printf %s "$link") \
            '{ok:true,format:$format,available:true,url:$url,link:$link}')"
    fi
    if [[ -n "$JSON_OUT" ]]; then printf '%s\n' "$result" | json_emit
    elif [[ -n "$link" ]]; then
        printf 'Personal subscription (keep private)\n%s\n' "$url"
        if [[ "$link" != "$url" ]]; then printf '%s\n' "$link"; fi
        if [[ "$FEED_KIND" == hiddify* ]]; then
            printf 'For direct RU traffic choose Russia in Hiddify and enable its regional direct rule.\n'
        elif [[ "$RU_BYPASS" == 1 && ( "$FEED_KIND" == happ || "$RU_READY" == 1 ) ]]; then
            printf 'Direct RU traffic exposes your IP to matching destinations.\n'
        else printf 'Full tunnel for public destinations.\n'; fi
        if command -v qrencode >/dev/null; then printf '%s' "$link" | qrencode -t ansiutf8; fi
    else printf 'Subscription revoked. Previously imported VPN credentials remain usable until disabled or reset.\n'; fi
}
