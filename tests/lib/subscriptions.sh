# shellcheck shell=bash
# Subscription integration with the synthetic node created in unit-routing.sh.
# All secrets stay in TMPD. No network or systemd instance is required.
(
    systemctl() { [[ "$*" == "is-active --quiet veiltrium-feeds.service" ]]; }
    SUB_CONFIG="$TMPD/feeds.conf"; SUB_GRANTS="$TMPD/grants"; SUB_DIR="$TMPD/feeds"
    SUB_ACME="$TMPD/feeds-acme"
    SUB_GROUP="$(id -gn)"
    mkdir "$SUB_GRANTS" "$SUB_DIR"
    SUB_DOMAIN=""; SUB_PORT=""; SUB_CERT=""; SUB_KEY=""
    feed_config
    [[ "$SUB_ACTIVE" == 0 && "$(feed_status bob)" == null ]]
    for bad in localhost 'a.example:12' '../example' 'test.example/path' 'test.example%p'; do
        if ( SUB_DOMAIN="$bad"; feed_config ) >/dev/null 2>&1; then exit 1; fi
    done
    # No prompt or implicit consent on pipes. Standalone numeric names and
    # a mix of operator-supplied keys with managed keys are ambiguous.
    NODE_IMPORT_FILE=""
    feed_offer <<<yes
    [[ -z "$SUB_DOMAIN" ]]
    # Simulate the real terminal descriptors. No other input should accept
    # the subscriber agreement, and an update must never ask again.
    if command -v script >/dev/null; then
        cat > "$TMPD/offer-check.sh" <<'EOF'
source ./veiltrium.sh
exec 7>&1
unset DEBIAN_FRONTEND VT_YES
old_layout_present() { return 1; }
NODE_IMPORT_FILE=""; SUB_DOMAIN=""; SUB_PORT=""; SUB_CERT=""; SUB_KEY=""
SUB_CONFIG=/dev/null; HY2_STATE="$PREVIOUS"; XRAY_STATE=/dev/null; TT_STATE=/dev/null
feed_offer
[[ "$SUB_DOMAIN" == "$EXPECT" ]]
EOF
        check_offer() {
            printf '%s\n' "$1" | PREVIOUS="$2" EXPECT="$3" CHECK="$TMPD/offer-check.sh" \
                script -qec 'bash "$CHECK"' /dev/null > "$TMPD/offer"
        }
        check_offer y /dev/null auto
        grep -Fq 'https://letsencrypt.org/repository/' "$TMPD/offer"
        check_offer '' /dev/null ''
        check_offer n /dev/null ''
        check_offer yes ./veiltrium.sh ''
        if grep -Fq 'Enable automatic subscriptions' "$TMPD/offer"; then exit 1; fi
    fi
    if ( SUB_DOMAIN=192.0.2.1; feed_config ) 2>/dev/null; then exit 1; fi
    if ( SUB_DOMAIN=auto; SUB_CERT=/tmp/other; feed_config ) 2>/dev/null; then exit 1; fi
    if ( SUB_DOMAIN=auto; SUB_KEY=/tmp/other; feed_config ) 2>/dev/null; then exit 1; fi
    (
        SUB_DOMAIN=auto
        feed_config
        [[ "$SUB_AUTO:$SUB_ACTIVE:$SUB_FIRST:$SUB_PORT:$SUB_FIXED" == 1:1:1:9443: ]]
        [[ "$SUB_CERT" == "$SUB_ACME/tls.pem" && "$SUB_CERT" == "$SUB_KEY" ]]
        PUBLIC_IP=10.10.0.2
        feed_prepare_auto >/dev/null
        [[ "$SUB_ACTIVE:$SUB_AUTO:$SUB_FIRST" == 0:0:0 ]]
    )
    (
        SUB_DOMAIN=auto; SUB_PORT=19001
        feed_config
        [[ "$SUB_AUTO:$SUB_PORT:$SUB_FIXED" == 1:19001:1 ]]
    )
    for bad in 'auto 9443 localhost' 'auto 9443 10.1.1.1' 'auto 9443 203.0.113.1 key' 'auto 80 203.0.113.1'; do
        if ( SUB_CONFIG="$TMPD/bad.conf"; echo "$bad" > "$SUB_CONFIG"; feed_config ) 2>/dev/null; then exit 1; fi
    done
    (
        SUB_CONFIG="$TMPD/auto.conf"; SCANNER_DIR="$TMPD"
        mkdir -m 700 "$SUB_ACME"
        printf 'auto 19443 %s\n' "$PUBLIC_IP" > "$SUB_CONFIG"
        feed_config
        [[ "$SUB_AUTO:$SUB_ACTIVE:$SUB_FIRST:$SUB_FIXED:$FEED_MOVE" == 1:1:0:1:0 ]]
        [[ "$SUB_DOMAIN:$SUB_PORT" == "$PUBLIC_IP:19443" ]]
        ( SUB_DOMAIN=none; feed_config; [[ "$SUB_AUTO:$SUB_ACTIVE" == 0:0 ]] )
        ( SUB_DOMAIN=manual.example.org; SUB_CERT=""; SUB_KEY=""; feed_config
          [[ "$SUB_AUTO:$FEED_MOVE" == 0:1 && "$SUB_KEY" == /etc/letsencrypt/live/manual.example.org/privkey.pem ]] )
        ( SUB_DOMAIN=""; SUB_CERT=""; SUB_KEY=""; SUB_PORT=19444; feed_config; [[ "$FEED_MOVE" == 1 ]] )
        ( PUBLIC_IP=203.0.113.8; install() { :; }; feed_prepare_auto >/dev/null
          [[ "$FEED_MOVE" == 1 && "$SUB_DOMAIN" == "$PUBLIC_IP" && ! -s "$SUB_ACME/ports.nft" ]] )
        AWG_ACTIVE=0; TT_ENABLE=0; SCANNER_BLOCK=0; SSH_SET=22; HY2_UID=12345; DNS_RULES=""
        firewall_text 0 > "$TMPD/auto.nft"
        grep -Fq 'meta nfproto ipv4 tcp dport @acme_http accept' "$TMPD/auto.nft"
        grep -Fq 'meta nfproto ipv4 tcp dport @feed_https accept' "$TMPD/auto.nft"
        if grep -Eq 'tcp dport (80|19443) accept' "$TMPD/auto.nft"; then exit 1; fi
        if nft_conf_strip < "$TMPD/auto.nft" | grep -q 'ports.nft'; then exit 1; fi
        # Simulate a blocked HTTP port, then recovery. No system service or
        # certificate authority may be contacted by this test.
        NODE_BIN=mock_acme
        mock_acme() { [[ "$1" == feed-check || -s "$SUB_CERT" ]]; }
        nft() { printf '%s\n' "$*" >>"$TMPD/ip-nft.calls"; }
        systemctl() { printf '%s\n' "$*" >>"$TMPD/ip-unit.calls"; }
        feed_check_tls() { [[ -s "$SUB_KEY" ]]; }
        feed_reload_tls() { [[ -s "$SUB_CERT" ]]; }
        write_if_changed "$SUB_ACME/first" main
        feed_activate >/dev/null
        [[ "$SUB_READY" == 0 && ! -s "$SUB_ACME/ports.nft" && ! -e "$SUB_GRANTS/main" ]]
        grep -q '^flush set inet veiltrium feed_https$' "$TMPD/ip-nft.calls"
        feed_status main | jq -e '.managed_ipv4 and .port==19443 and (.ready|not)' >/dev/null
        if (feed_command main subscribe singbox) >/dev/null 2>&1; then exit 1; fi
        printf 'synthetic\n' > "$SUB_CERT"
        feed_activate
        [[ "$SUB_READY" == 1 && "$(< "$SUB_ACME/ports.nft")" == 'elements = { 19443 }' ]]
        grep -Fq 'add element inet veiltrium feed_https { 19443 }' "$TMPD/ip-nft.calls"
        RU_READY=0; R_SITE=""; R_UUID=""; R_PUB=""; R_SID=""; TT_URL=""; T_USER=""
        feed_bootstrap
        feed_load main
        [[ "$FEED_CREATED" == 1 && "$FEED_KIND" == singbox && ! -e "$SUB_ACME/first" && -s "$FEED_FILE" ]]
        jq -e --arg ip "$PUBLIC_IP" '
            (.body|fromjson|.route.rules|map(select(has("ip_cidr")))) ==
                [{network:"tcp",ip_cidr:[($ip+"/32")],port:19443,outbound:"direct"}]' "$FEED_FILE" >/dev/null
        (
            RU_READY=1; RU_DATE="$(date -u +%F)"
            feed_render main singbox
            jq -e --arg ip "$PUBLIC_IP" '
                [.body,.fallback]|all(fromjson|.route.rules|any(
                    .network=="tcp" and .ip_cidr==[($ip+"/32")] and .port==19443 and .outbound=="direct"))' \
                "$TMPD/feed.json" >/dev/null
        )
        jq -e '.body|fromjson|any(.outbounds[]; .type=="hysteria2" and .tls.insecure==false)' "$FEED_FILE" >/dev/null
        MODE=subscription; JSON_OUT="$TMPD/ip-link.json"
        feed_command main subscription ""
        jq -e --arg ip "$PUBLIC_IP" '.url|startswith("https://"+$ip+":19443/s/")' "$JSON_OUT" >/dev/null
        cp "$JSON_OUT" "$TMPD/original-link"
        (
            feed_reload_tls() { return 1; }
            feed_activate >/dev/null
            [[ "$SUB_READY" == 0 && ! -s "$SUB_ACME/ports.nft" && -s "$SUB_GRANTS/main" ]]
            grep -q '^disable --now veiltrium-feeds.service$' "$TMPD/ip-unit.calls"
        )
        feed_activate; feed_refresh_all; feed_bootstrap; feed_command main subscription ""
        cmp "$JSON_OUT" "$TMPD/original-link"
        if grep -Fq "$FEED_TOKEN" "$TMPD/ip-nft.calls" "$TMPD/ip-unit.calls" "$SUB_CONFIG"; then exit 1; fi
        feed_command main unsubscribe ""
        feed_bootstrap; feed_refresh_all
        [[ ! -e "$SUB_GRANTS/main" ]]
        write_if_changed "$SUB_ACME/first" main
        feed_drop main; feed_bootstrap
        [[ ! -e "$SUB_GRANTS/main" && ! -e "$SUB_ACME/first" ]]
        for file in feeds-acme/account.pem feeds-acme/tls.pem feeds.conf feeds/main; do
            if export_name_ok "veiltrium/$file"; then exit 1; fi
        done
    )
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
