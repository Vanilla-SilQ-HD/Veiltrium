usage() {
    banner
    printf '\n'
    sed -n '/^#  Modes:/,/^#  Without VLESS/p' "$0" | sed -e 's/^#$//' -e 's/^#  \{0,1\}//'
    cat <<'EOF'

Settings (environment variables, saved where noted):
  REALITY_CANDIDATES="a.com b.com"  Reality candidates (saved; "default" = built-in list)
  REALITY_SNI=a.com                 use exactly this Reality site (checked first)
  HY2_SNI=name | auto               Hysteria SNI and certificate name (saved)
  HY2_MASQUERADE_URL=url | auto     Hysteria masquerade page (saved)
  TT_SNI=name | auto                TrustTunnel hostname and certificate name (saved)
  SUB_DOMAIN=auto                   HTTPS on your public IPv4, accept Let's Encrypt terms
                                    https://letsencrypt.org/repository/ (public IP in CT logs)
                                    allow TCP 80 for validation and the HTTPS port below
  SUB_DOMAIN=feeds.example.org      enable HTTPS subscriptions (none to disable and revoke all)
  SUB_PORT=9443                     subscription TCP port, 1024-65535
  SUB_CERT=PATH SUB_KEY=PATH         domain only, trusted pair in /etc/letsencrypt/live/$SUB_DOMAIN
  PANEL_ENABLE=0                    no web panel (it listens on 127.0.0.1 only; SSH tunnel)
  PANEL_PORT=2096                   the panel's port on 127.0.0.1 (saved)
  PANEL_VPN=0                       the panel through the SSH tunnel only (default 1: also through
                                    VLESS Reality with a separate admin profile, see panel.txt; saved)
  GLOBALPING=0                      no check from Russian networks (it sends the server's address
                                    to Globalping probes, also every 6 hours; saved; default 1)
  STANDBY_HOSTS=1.2.3.4[,...] | none   standby servers (max 3, same ports) added to every client
                                    link and config, so clients switch if this address is blocked (saved)
  NODE_NAME=PL | auto | none        node name in client apps: Veiltrium-PL (saved; default:
                                    the server's country, detected once)
  VT_EXPORT_PASSPHRASE / VT_IMPORT_PASSPHRASE   passphrase for --export / --import without a
                                    terminal (otherwise it is asked for; 12+ characters on export)

Alerts and updates (outbound only; a service down, no reach from Russia, a rollback):
  ALERT_TG_TOKEN + ALERT_TG_CHAT    Telegram bot token and chat id for alerts (saved in
                                    /etc/veiltrium/alerts.env, root only; "none" clears)
  ALERT_WEBHOOK=https://...         a URL that gets a JSON POST on every alert (saved; "none" clears)
  VT_YES=1                          --update without the question (--uninstall: VT_YES=uninstall)

Ports and protocols:
  AWG_ENABLE=1 | 0                 AmneziaWG 3.1 (new supported nodes: on, upgrades: keep)
  AWG_PORT=51820                   free UDP port 1024-65535 (otherwise detected once)
  AWG_MTU=auto | 1280-1420         derive MTU from the uplink, or explicitly set a safe value
  RU_BYPASS=1 | 0                  direct RU routes in supported profiles (new nodes: on, saved)
                                    direct destinations see the device IP; import the new profile
  HY2_PORT=443                      Hysteria UDP port (an existing node keeps its port)
  REALITY_PORT=443                  Reality TCP port (an existing node keeps its port unless given)
  TT_PORT=8443                      TrustTunnel TCP+UDP port (kept the same way)
  REALITY_ENABLE=0                  no VLESS Reality
  TT_ENABLE=0                       no TrustTunnel
  REALITY_FP=chrome                 TLS client fingerprint in the VLESS link (default chrome)
  REALITY_RESELECT=1                same as --reselect-reality
  PUBLIC_IP=1.2.3.4                 the server's address for the links (behind NAT; default: detected)

Protection and checks:
  SCANNER_BLOCK=0                   no scanner blocklist on the proxy ports
  RU_BLOCKLISTS="url ..."           URLs of RKN block lists (domains, one per line); such names are
                                    never chosen as server names
  MTS_MAX_AGE_DAYS=14               home-network probe results older than this are ignored

Reboots and regeneration:
  VT_AUTO_REBOOT=0                  a new node does not reboot by itself when updates need it
  AUTO_REBOOT_TIME=01:30            time of the nightly reboot for updates (server time)
  VT_RECONFIGURE=1                  new passwords, keys and certificates (every client must be updated)
  TRIAL_MINUTES=30                  default trial length (same as --trial-minutes)

Every variable can be written before the command:  VAR=value bash veiltrium.sh
Short command on an installed node:  veiltrium help

Options:
  --trial-minutes N                 trial length, 5..240 (default 30)
  --json FILE | -                   with --diagnose, --dry-run, --status and the client modes:
                                    write a JSON document there ("-": stdout, human text to stderr)
EOF
}
