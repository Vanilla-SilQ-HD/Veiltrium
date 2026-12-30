# Subscription integration with the synthetic node created in unit-routing.sh.
# All secrets stay in TMPD. No network or systemd instance is required.
(
    systemctl() { [[ "$*" == "is-active --quiet veiltrium-feeds.service" ]]; }
    SUB_CONFIG="$TMPD/feeds.conf"; SUB_GRANTS="$TMPD/grants"; SUB_DIR="$TMPD/feeds"
    SUB_GROUP="$(id -gn)"
    mkdir "$SUB_GRANTS" "$SUB_DIR"
    SUB_DOMAIN=""; SUB_PORT=""; SUB_CERT=""; SUB_KEY=""
    feed_config
    [[ "$SUB_ACTIVE" == 0 && "$(feed_status bob)" == null ]]
    for bad in localhost 'a.example:12' '../example' 'test.example/path' 'test.example%p'; do
        if ( SUB_DOMAIN="$bad"; feed_config ) >/dev/null 2>&1; then exit 1; fi
    done
    SUB_DOMAIN=SUB.example.org
    feed_config
    [[ "$SUB_ACTIVE" == 1 && "$SUB_DOMAIN" == sub.example.org && "$SUB_PORT" == 9443 && "$SUB_KEY" == /etc/letsencrypt/live/sub.example.org/privkey.pem ]]
    printf '%s %s %s %s\n' "$SUB_DOMAIN" "$SUB_PORT" "$SUB_CERT" "$SUB_KEY" > "$SUB_CONFIG"
    ( SUB_DOMAIN=""; SUB_PORT=""; SUB_CERT=""; SUB_KEY=""; feed_config; [[ "$SUB_PORT" == 9443 && "$FEED_MOVE" == 0 ]] )
    ( SUB_PORT=9944; feed_config; [[ "$FEED_MOVE" == 1 ]] )
    if ( SUB_PORT=0800; feed_config ) >/dev/null 2>&1; then exit 1; fi
    if ( SUB_CERT='/tmp/x%p'; feed_config ) >/dev/null 2>&1; then exit 1; fi
    if ( SUB_KEY='/../tmp/key'; feed_config ) >/dev/null 2>&1; then exit 1; fi

    # Synthetic CA scoped to one helper process. A hostname mismatch and
    # a certificate outside the trust store must both fail.
    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$TMPD/feed.key" -out "$TMPD/feed.crt" -subj '/CN=sub.example.org' \
        -addext "subjectAltName=DNS:sub.example.org" -days 1 2>/dev/null
    verify() { "$NODE_BIN" feed-check "$1" "$TMPD/feed.crt" "$2"; }
    SSL_CERT_FILE="$TMPD/feed.crt" verify "$SUB_DOMAIN" "$TMPD/feed.key"
    if verify "$SUB_DOMAIN" "$TMPD/feed.key" 2>/dev/null; then exit 1; fi
    if SSL_CERT_FILE="$TMPD/feed.crt" verify wrong.example.org "$TMPD/feed.key" 2>/dev/null; then exit 1; fi
    if SSL_CERT_FILE="$TMPD/feed.crt" verify "$SUB_DOMAIN" "$TMPD/private.pem" 2>/dev/null; then exit 1; fi

    MODE=subscribe; JSON_OUT="$TMPD/secret.json"
    STANDBY=(203.0.113.12)
    feed_command bob subscribe singbox
    feed_load bob
    [[ "$(stat -c %a "$FEED_FILE")" == 640 && "$(stat -c %a "$SUB_GRANTS/bob")" == 600 && "$(stat -c %a "$JSON_OUT")" == 600 ]]
    [[ "${FEED_FILE##*/}" != "$FEED_TOKEN" && "$(jq -r .url "$JSON_OUT")" == "https://sub.example.org:9443/s/$FEED_TOKEN" ]]
    jq -e '.link == ("sing-box://import-remote-profile?url=" + (.url|@uri) + "#Veiltrium-bob")' "$JSON_OUT" >/dev/null
    jq -e --arg pk "$PK_SHA" '
        .format=="singbox" and (.date|length)==10 and
        (.body|fromjson|.route.rules|any(has("ip_cidr"))) and
        (.fallback|fromjson|.route.rules|all(has("ip_cidr")|not)) and
        ([.body,.fallback]|all(fromjson|[.outbounds[]|select(.type=="hysteria2")]|length==2 and all(
           .password=="bob:bobpass" and .tls.insecure==false and .tls.certificate_public_key_sha256==[$pk])))' "$FEED_FILE" >/dev/null
    old="$FEED_FILE"
    client_json bob "" > "$TMPD/document"
    jq -e '.subscription=={format:"singbox",ready:true,available:true}' "$TMPD/document" >/dev/null
    if grep -Fq "$FEED_TOKEN" "$TMPD/document" "$FEED_FILE"; then exit 1; fi
    cp "$JSON_OUT" "$TMPD/current"
    feed_command bob subscription ""
    cmp "$JSON_OUT" "$TMPD/current"
    if ( PK_SHA=""; feed_command bob subscribe singbox ) >/dev/null 2>&1; then exit 1; fi
    if ( feed_command bob subscribe hy2 ) >/dev/null 2>&1; then exit 1; fi
    [[ -s "$old" ]]
    ( RU_BYPASS=0; RU_READY=0; feed_refresh_all )
    jq -e '(.body|fromjson|.route.rules|all(has("ip_cidr")|not))' "$old" >/dev/null
    feed_command bob subscribe happ
    feed_load bob
    [[ ! -e "$old" ]]
    jq -e '(.body|split("\n")|.[1:3]|length==2 and all(startswith("vless://"))) and (.body|contains("hysteria2")|not)' "$FEED_FILE" >/dev/null
    happ_rules() { jq -r '.body|split("\n")[0]|ltrimstr("happ://routing/onadd/")' "$FEED_FILE" | base64 -d; }
    happ_rules | jq -e '.GlobalProxy=="true" and .DirectIp==["geoip:ru"] and (.DirectSites|index("domain:ru"))!=null' >/dev/null
    ( RU_BYPASS=0; feed_refresh bob )
    happ_rules | jq -e '.DirectIp==[] and .DirectSites==[]' >/dev/null
    feed_command bob subscribe hiddify
    feed_load bob
    jq -e '(.body|startswith("vless://")) and (.body|contains("hysteria2")|not)' "$FEED_FILE" >/dev/null
    jq -e '.link==("hiddify://import/"+.url+"#Veiltrium-bob")' "$JSON_OUT" >/dev/null
    ( R_SITE=""; feed_refresh_all )
    [[ ! -e "$FEED_FILE" ]]
    feed_refresh_all
    [[ -s "$FEED_FILE" ]]
    feed_command bob subscribe hiddify-awg
    feed_load bob
    jq -er '.body|ltrimstr("awg://")' "$FEED_FILE" | base64 -d | cmp -s - "$base.awg.conf"
    bob_file="$FEED_FILE"
    feed_command main subscribe singbox
    feed_command bob unsubscribe ""
    [[ ! -e "$SUB_GRANTS/bob" && ! -e "$bob_file" && -e "$SUB_GRANTS/main" ]]
    feed_command bob subscribe happ
    CL_STATE=(disabled)
    feed_refresh_all
    [[ ! -e "$SUB_GRANTS/bob" ]]
    if (feed_command bob subscribe happ) >/dev/null 2>&1; then exit 1; fi
    if (feed_command ../bob subscribe happ) >/dev/null 2>&1; then exit 1; fi
    feed_load main
    feed_clear
    [[ ! -e "$FEED_FILE" && ! -e "$SUB_GRANTS/main" ]]
    echo "Subscription formats, rotation, revocation, TLS and profile privacy passed"
)
