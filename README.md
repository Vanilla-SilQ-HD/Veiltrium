English | [Русский](README.ru.md)

<div align="center">

# Veiltrium

**Secure Multi-Protocol VPN Deployment**

Automatic setup of Hysteria 2, VLESS Reality, TrustTunnel and AmneziaWG 3.1 on Ubuntu.

[![release](https://img.shields.io/github/v/release/Vanilla-SilQ-HD/Veiltrium?filter=v*&label=release&style=flat-square)](https://github.com/Vanilla-SilQ-HD/Veiltrium/releases/latest)
[![checks](https://img.shields.io/github/actions/workflow/status/Vanilla-SilQ-HD/Veiltrium/fast.yml?branch=main&label=checks&style=flat-square)](https://github.com/Vanilla-SilQ-HD/Veiltrium/actions/workflows/fast.yml)
[![license](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![platform](https://img.shields.io/badge/platform-Ubuntu%2024.04%20%7C%2026.04-lightgrey?style=flat-square)](#supported-systems)

</div>

Veiltrium installs a VPN node with one Bash file (`veiltrium.sh`). The installer verifies pinned SHA-256 digests for the upstream proxy binaries and Veiltrium components. It checks service and firewall changes, rolls back failed changes and can check the public address from Russian networks.

On a new server, supported profiles send Russian destinations directly by default. **These destinations see the device’s real IP.** Use `RU_BYPASS=0 bash veiltrium.sh` for a full internet tunnel or choose the full profile in the panel. Existing nodes keep their routing policy and enabled protocols when upgrading.

## Quick start

On the server, as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/Vanilla-SilQ-HD/Veiltrium/main/veiltrium.sh && bash veiltrium.sh
```

The first interactive install offers **subscriptions without a domain**. Answer `y` if you accept the [Let’s Encrypt terms](https://letsencrypt.org/repository/) and public logging of the server IP. Allow TCP ports 80 and 9443 at the provider. The installer will show a private QR for `main`. [How subscriptions work](#qr-codes-links-and-automatic-updates).

Read the script before you run it: it changes the firewall, SSH settings and system updates of the server. The run takes a few minutes and prints the connection details of the first client at the end. Afterwards the short command `veiltrium` is available:

```bash
veiltrium status         # a fast overview of the node
veiltrium add anna       # a new client with its own credentials for all protocols
veiltrium qr anna        # QR codes of the client's links in the terminal
```

## Contents

- [Features](#features)
- [How it compares](#how-it-compares)
- [Architecture](#architecture)
- [Protocols](#protocols)
- [Supported systems](#supported-systems)
- [Using it](#using-it)
- [Phones and apps](#phones-and-apps)
  - [QR codes, links and automatic updates](#qr-codes-links-and-automatic-updates)
  - [AmneziaWG and direct RU routing](#amneziawg-and-direct-ru-routing)
- [Moving to a new server and standby servers](#moving-to-a-new-server-and-standby-servers)
- [Settings](#settings)
- [Security model](#security-model)
- [Reference](#reference)
- [Development](#development)
- [Tests](#tests)
- [Known limitations](#known-limitations)
- [Changelog](#changelog)
- [License](#license)

## Features

**Protocols and TLS identities**

- The default setup includes Hysteria 2, VLESS Reality, TrustTunnel and, on supported hosts, AmneziaWG. Set `REALITY_ENABLE=0`, `TT_ENABLE=0` or `AWG_ENABLE=0` to disable individual protocols.
- Hysteria, Reality and TrustTunnel have independent TLS identities. AmneziaWG has its own server key and a separate key pair and preshared key per device.
- Measured Reality site selection: candidates are checked directly and with a real Reality client on an isolated loopback instance. The choice comes from a reproducible score, with no random picks and no rotation on re-runs.
- Client apps show the node as `Veiltrium-<country>` (for example `Veiltrium-PL`).

**Security and hardening**

- One run upgrades Ubuntu, enables automatic security updates, configures SSH, nftables, fail2ban and the kernel, then checks the enabled protocols and exports profiles.
- Each proxy runs as its own system user in a systemd sandbox and cannot reach the server itself, private networks or SMTP.
- The `inet veiltrium` table restricts inbound connections to SSH and configured VPN ports. Traffic forwarded from the tunnel has separate filtering and NAT rules.
- Secrets stay in root-only files; connection details never enter the install log.

**Reliability**

- Transactional proxy and firewall changes with automatic rollback: backup, pending marker, real-client check, commit. Errors, Ctrl+C, SIGTERM, SIGKILL and power loss restore the last confirmed settings without a manual step. System packages, SSH and sysctl hardening are outside these transactions.
- Re-running the installer preserves keys and assigned ports. It can update an automatic MTU, the uplink, binaries and the RU list. Unchanged working services keep running.
- `--diagnose` and `--dry-run` change nothing; a JSON report without secrets lives in `/var/lib/veiltrium/report.json`.

**Censorship awareness**

- A server name on the block list of Roskomnadzor (RKN) is never chosen for Reality, Hysteria 2 or TrustTunnel.
- [Globalping](https://globalping.io) probes in Russian networks (MTS, Rostelecom and others) check that the server's address answers: at install time, on request, and automatically every 6 hours.
- TSPU stall detection: the optional router probe reports `stalled` when a tunnel connects but the transfer freezes after 16-20 KB (the cut-off of TSPU, the DPI equipment of Russian providers).
- Up to three standby addresses for Hysteria, Reality and TrustTunnel. Automatic selection in the sing-box profile covers Hysteria and Reality. AmneziaWG uses one endpoint per profile.
- An encrypted export carries the keys and client records to a new VPS. Import the updated profiles after a move.

**Clients**

- `main` and up to 250 added clients. Create a separate client for every device. Two devices using the same AmneziaWG keys will compete for the same peer.
- Per-client traffic limit, expiry date, periodic reset and a manual disable switch, enforced by a timer.
- Traffic counters per client and protocol, with no extra software in the data path.
- Each enabled client gets import files for the configured protocols. QR codes cover links and the compact AmneziaWG configuration.

**Operations**

- A short command, `veiltrium`, on the server.
- Alerts to a Telegram bot or a webhook (a service down, no reach from Russia, a rollback).
- An audit log of every change, `--update` and `--check-update`, and a safe `--uninstall`.
- A web panel in English and Russian: overview, clients, limits, traffic, links, QR codes, check from Russia.

## How it compares

How Veiltrium compares with typical one-click VPN install scripts (generic; no project is named).

| | Typical one-click script | Veiltrium |
|---|---|---|
| Binaries | varies by installer | version and SHA-256 checks for upstream proxies, the panel and the node helper |
| Changing a working node | edits in place, a failure leaves a half-configured server | transaction with a real-client check; automatic rollback on error, signal or power loss |
| Re-running | varies by installer | preserves identities, validates saved ports and skips restarts for unchanged services |
| Service isolation | proxies run as root | own user per proxy, systemd sandbox, egress filter against the server itself, private ranges and port 25 |
| Admin interface | a public port with a panel | none open: panel on `127.0.0.1`, reached through an SSH tunnel or a separate admin VLESS profile, actions through a root helper with a fixed list of requests |
| Self-signed TLS | `insecure=true` in the link | certificate pinning in links and sing-box JSON |
| Reachability from Russia | not checked | RKN list filter, Globalping check at install and every 6 hours, optional probe from a home router |
| Moving a node | reinstall and re-issue every link | encrypted export and import with the same keys |
| Tests | varies by installer | FAST on each PR, integration on installed nodes and FULL for sensitive changes and releases |

## Architecture

```mermaid
flowchart TB
    C["Clients<br/>phones, router, apps"] --> FW["nftables, table inet veiltrium<br/>scanner sets, SSH rate limit"]
    FW -->|"UDP 443"| H["Hysteria 2"]
    FW -->|"TCP 443"| R["VLESS Reality (Xray)"]
    FW -->|"TCP+UDP 8443"| T["TrustTunnel"]
    FW -->|"UDP, selected once"| W["AmneziaWG 3.1<br/>vtawg0"]
    W --> N["Filtered forwarding and NAT"] --> I
    H --> E["proxy_egress filter<br/>no server addresses, no private ranges, no port 25"]
    R --> E
    T --> E
    E --> I(("Internet"))

    A["Admin"] -.->|"ssh -N -L 2096:127.0.0.1:2096"| P["Web panel<br/>127.0.0.1:2096"]
    A -.->|"admin VLESS profile<br/>http://SERVER_IP:2096/"| R
    R -.->|"@panel only"| P
    P -->|"unix socket"| HP["Root helper<br/>fixed list of requests"]
    HP --> S["veiltrium.sh<br/>--helper"]

    subgraph TM["systemd timers"]
        direction LR
        T1["traffic and enforce<br/>5 min"]
        T2["russia-check<br/>6 h"]
        T3["watch<br/>5 min, alerts only"]
        T4["scanner-block<br/>weekly"]
        T5["recover and watchdog<br/>rollback"]
    end
    TM -.-> S
```

## Protocols

| Protocol | Preferred port | Server identity | Clients verify the server by |
|---|---|---|---|
| Hysteria 2 (`v2.14.0`) | 443/UDP (QUIC) | own self-signed certificate (EC P-256) | certificate pin: `pinSHA256` in links, `certificate_public_key_sha256` in sing-box |
| VLESS + Reality + Vision (Xray `v26.11.9`) | 443/TCP | a real third-party HTTPS site (Reality `target`/`serverNames`) | the Reality public key, UUID and shortId |
| TrustTunnel (endpoint `v1.3.1`) | 8443/TCP+UDP (HTTP/2 and HTTP/3) | own self-signed certificate, embedded in the `tt://` link | the embedded certificate as the only trust anchor |
| AmneziaWG 3.1 ([Go v3.1.20261221](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261221)) | automatically selected UDP | server key pair | pinned public key in the profile |

For Reality, use a client that supports the X25519MLKEM768 key share. CI checks the AWG Manager sing-box build. Older clients may accept the JSON and still fail to connect. **AWG Manager** is a router application. An [AmneziaWG 3.1](https://docs.amnezia.org/documentation/amnezia-wg/) profile requires a client with 3.1 support.

## Supported systems

- Ubuntu **26.04** (primary target) and **24.04** (also covered by CI).
- amd64 and arm64.
- systemd, nftables and OpenSSH. AmneziaWG uses the official userspace implementation with `/dev/net/tun` and network administration permissions for setup. It requires no DKMS build. A provider can still restrict TUN or filter UDP in its own firewall.

## Using it

The installer writes the short command `/usr/local/bin/veiltrium`, which runs the installed copy of the script. Any installer option works too, for example `veiltrium --dry-run`; `veiltrium help` lists all modes and settings.

| Short command | Full form | What it does |
|---|---|---|
| `veiltrium status` | `--status` | fast overview, no tests, no secrets (`--json -` for JSON) |
| `veiltrium clients` | `--list-clients` | the clients of the node |
| `veiltrium add NAME` | `--add-client NAME` | a new client; prints details, saves `/root/veiltrium/clients/NAME.txt` |
| `veiltrium remove NAME` | `--remove-client NAME` | revoke a client |
| `veiltrium show NAME` | `--show-client NAME` | connection details of a client |
| `veiltrium subscribe NAME FORMAT` | `--subscribe NAME FORMAT` | issue or replace a personal link and QR |
| `veiltrium subscription NAME` | `--subscription NAME` | show the current subscription |
| `veiltrium unsubscribe NAME` | `--unsubscribe NAME` | revoke downloads |
| `veiltrium refresh-feeds` | `--refresh-feeds` | refresh published profiles and check the certificate |
| `veiltrium qr NAME` | `--qr NAME` | terminal QR codes of the client's links |
| `veiltrium reset NAME` | `--reset-client NAME` | new credentials, same name |
| `veiltrium limit NAME ...`, `disable NAME`, `enable NAME` | `--set-client`, `--disable-client`, `--enable-client` | limit, expiry, periodic reset, switch off and on |
| `veiltrium traffic` | `--traffic` | traffic per client |
| `veiltrium russia` | `--check-russia` | do Russian networks reach this server? |
| `veiltrium diagnose` | `--diagnose` | check the node, change nothing |
| `veiltrium audit [N]` | `--audit [N]` | the last N lines of the audit log |
| `veiltrium export FILE` | `--export FILE` | pack the node, encrypted |
| `veiltrium test-alert` | `--test-alert` | test message to the alert channels |
| `veiltrium check-update`, `update` | `--check-update`, `--update` | look for a newer release, install it |
| `veiltrium panel-password` | `--panel-password` | new web panel password |
| `veiltrium uninstall` | `--uninstall` | remove Veiltrium |
| `veiltrium install` | (no option) | the same as re-running the installer |

Options without a short form: `--reselect-reality`, `--dry-run`, `--trial-reality`, `--trial-minutes`, `--trial-stop`, `--enforce`, `--traffic-reset`, `--import`, `--import-mts`.

**Web panel.** The panel listens only on `127.0.0.1`. The example uses the default port `2096`. If this port was occupied or set manually, use the SSH command and address in `/root/veiltrium/panel.txt`. Open the tunnel on your computer and browse to `http://localhost:2096/`.

```bash
ssh -N -L 2096:127.0.0.1:2096 root@SERVER_IP
```

If `/root/veiltrium/panel.txt` includes an admin VLESS profile, you can import it into a VPN app. Open the panel address in that file (`http://SERVER_IP:2096/` in this example) only while the admin profile is connected.

The password is printed at the end of the install and kept in `/root/veiltrium/panel.txt`. The details are in the web panel entry of the [reference](#reference) below.

## Phones and apps

For `main`, look in `/root/veiltrium/client.*`. Added clients use `/root/veiltrium/clients/NAME.*`. Files containing keys are private (`0600`). Use the panel or `--show-client NAME --json -` to obtain the same data. Disabling a client removes its profiles and hides credentials until re-enabled.

| File | What it is | For |
|---|---|---|
| `.singbox.json` | TUN, DNS over HTTPS through the proxy, automatic Hysteria/Reality selection and direct RU routes when enabled | apps that accept complete sing-box JSON |
| `.sub` | base64 VLESS links for the primary and standby servers, without routing or automatic updates | v2rayNG, v2rayN and Happ with VLESS enabled |
| `.singbox.full.json` | same selection without RU exclusions | available alongside the split profile |
| `.awg.conf` | compact full tunnel, also in `veiltrium qr NAME` | AmneziaWG 3.1, one device per client |
| `.awg.ru.conf` | VPN routes excluding Russian IPv4 and IPv6 allocations and the server endpoint | desktop clients that can handle large route tables |
| `.tt.toml`, `.tt.ru.toml` | full and direct RU variants with the server certificate embedded | [TrustTunnel CLI](https://github.com/TrustTunnel/TrustTunnelClient/blob/v1.3.0/trusttunnel/README.md) |

### QR codes, links and automatic updates

Open **QR, links and subscriptions** on an active client's card. Use a separate client for each device. Scan the code in the selected app or import the link. Direct connections expose the user's regular IP to the destination and are outside the server's VPN counters.

**One-time import.** Select one-time VLESS Reality or AmneziaWG 3.1 import in Hiddify. In [Hiddify routing](https://hiddify.com/app/Routing-in-Hiddify-app/), choose Russia once, enable the regional direct rule and destination resolution. These settings affect other profiles in the app. A raw link or QR provides credentials. The app supplies the regional rules. Use `veiltrium qr main` in a terminal. Import again after key changes.

**Subscribe without a domain.** Use a VPS with a stable public IPv4 address. Confirm with `y` on first install. Press Enter to skip. The prompt also skips setup after 60 seconds. For an unattended install or to enable subscriptions later, run the commands below. Both methods accept the [Let’s Encrypt terms](https://letsencrypt.org/repository/). The server IP appears in [public certificate logs](https://letsencrypt.org/docs/ct-logs/). Keep the private URL on the server and device.

```bash
SUB_DOMAIN=auto bash veiltrium.sh
veiltrium subscription main
```

- Allow inbound TCP 80 at the provider for [IP validation](https://letsencrypt.org/docs/challenge-types/#http-01-challenge) during issuance and renewal. Keep this port free on the server. Veiltrium opens the local firewall for validation only and leaves other web servers running. If port 80 is permanently occupied, use your domain and certificate or a one-time import.
- Allow inbound TCP 9443 for HTTPS profiles. If the default is busy at initial setup, the installer selects a free port and reports it at the end. An explicit `SUB_PORT` and a saved port stay fixed. Behind NAT, forward both ports to the VPS and supply `PUBLIC_IP` if needed.
- Veiltrium obtains a [trusted 160-hour IP certificate](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability). The timer checks it every six hours and starts renewing after about three days. A failed renewal keeps the current certificate while valid. If initial issuance fails, the VPN stays available while subscriptions wait for a trusted certificate. Run `veiltrium refresh-feeds` to retry now. Check `journalctl -u veiltrium-feeds-refresh.service` for details.
- Initial activation creates a personal `singbox` subscription for `main`. Scan the QR in a compatible app or import the HTTPS URL. Run `veiltrium subscription main` to show it again. Renewing the certificate keeps the same QR. The managed sing-box subscription routes TCP to its exact IP and HTTPS port directly so updates still work with the VPN connected. This exception also applies in full tunnel mode. Issue separate links for other devices via the panel or `veiltrium subscribe NAME FORMAT`.
- Remove old subscriptions on every device before giving up an IP address. Its next owner can get a new certificate and receive requests to the old URL. After moving, rerun the installer, issue new links and import them manually. Node imports, key resets and address changes never restore revoked links.

**With your own domain.** Point a subdomain at the VPS, allow inbound TCP 9443 at the hosting provider and provision a trusted certificate first. The default paths are `fullchain.pem` and `privkey.pem` in `/etc/letsencrypt/live/DOMAIN/`. Use `SUB_CERT` and `SUB_KEY` for custom absolute paths. The key must be owned by root with mode `0600` or `0400`. Your ACME client handles issuance and renewal. The installer checks the trust chain, dates, hostname and key pair. Run as root with your own hostname.

```bash
SUB_DOMAIN=feeds.example.org SUB_PORT=9443 RU_BYPASS=1 bash veiltrium.sh
veiltrium subscribe main singbox
```

| Format | Import behavior |
|---|---|
| `singbox` | Confirm the remote profile in a [compatible sing-box client](https://sing-box.sagernet.org/en/docs/clients/general/). It includes Hysteria 2 with [public key verification](https://sing-box.sagernet.org/en/docs/configuration/shared/tls/), available VLESS endpoints and standbys. With `RU_BYPASS=1` and a current list, Russian IPv4 and IPv6 allocations and `.ru`, `.рф` and `.москва` go direct. |
| `happ` | Paste or scan the HTTPS URL in Happ. The app receives [routing rules](https://www.happ.su/main/ru/dev-docs/routing) with VLESS and applies them on import. The rules use domain suffixes and the app's GeoIP data. |
| `hiddify`, `hiddify-awg` | Import the [Hiddify link](https://hiddify.com/app/URL-Scheme/) or HTTPS URL. The connection details for VLESS or AmneziaWG update automatically. Select the region once as above. |

`RU_BYPASS=0` disables direct RU rules in the sing-box and Happ feeds. Turn off Hiddify's regional rule separately. The compact QR in standard AmneziaWG clients uses a full tunnel. See the next section for split routing.

**Hysteria 2.** The advanced `hysteria2://` link is for the [official client](https://v2.hysteria.network/docs/advanced/Full-Client-Config/) with `pinSHA256` verification. Some importers accept `insecure=1` while dropping the self-signed certificate pin. Generic QR codes, `.sub`, Happ and Hiddify feeds therefore exclude that URI. Replace older profiles imported from that URI in third-party clients. Use `singbox` for automatic updates with Hysteria 2.

**Updates and revocation.** The suggested interval is one hour. The actual schedule depends on the app and OS. The server checks its TLS certificate and route cache and refreshes published profiles every six hours. If the verified list is over 45 days old, the next sing-box download uses a full tunnel. Offline devices and static files retain their previous configuration.

- `veiltrium subscription main` displays the existing private link and QR. `veiltrium subscribe main FORMAT` replaces the previous link for that device.
- `veiltrium refresh-feeds` runs the refresh manually. Inspect the listener and timer with `systemctl status veiltrium-feeds.service veiltrium-feeds-refresh.timer`.
- `veiltrium unsubscribe main` stops downloads. Imported VPN credentials remain valid. After a leak, disable the affected added client and reset its credentials with `veiltrium reset NAME`. Rotating `main` with `VT_RECONFIGURE=1` changes all clients.
- Disabling, removing or resetting a client revokes its subscription. Re-enabling does not restore it. Changing the subscription host or port, importing a node or rotating all credentials revokes all links.
- `SUB_DOMAIN=none bash veiltrium.sh` revokes subscriptions, stops the service and closes its port in Veiltrium's firewall. A first install without opt-in leaves subscriptions off. Reinstalls keep saved settings.

**Protect the link and QR like a password.** Anyone with the URL can download the device credentials. A dedicated HTTPS service reads published profiles without access to the panel or the token registry. The panel stays on `127.0.0.1`. Avoid external QR generators and proxies or tools that log full request paths. The token registry and subscription certificate stay out of node exports.

### AmneziaWG and direct RU routing

On a new installation Veiltrium checks TUN, connected routes, the internet interface and its MTU. It selects a free UDP port and non-overlapping private IPv4 /24 and IPv6 /64 networks. With an uplink MTU of 1500 the default tunnel MTU is 1372. IPv6 stays inside the tunnel and is blocked on the server if it cannot be forwarded safely. Allow the chosen UDP port in your provider’s firewall. Check the port and readiness with `veiltrium status`.

To enable both features on an existing node, run this **with the new installer** as root. No key reset is required.

```bash
AWG_ENABLE=1 RU_BYPASS=1 bash veiltrium.sh
veiltrium status
```

Choose the device, application and routing in the panel. Import the new file on each device. Imported local files stay unchanged. `AWG_ENABLE=0` stops the service and retains its keys for later use. `RU_BYPASS=0` removes the split variants on the next installer run.

- The sing-box profiles use a dual-stack TUN interface. sing-box checks Russian network allocations and the domain suffixes `.ru`, `.рф` and `.москва`. TrustTunnel CLI uses only IP ranges. Domain exclusions in CLI 1.3.0 could also send unrelated sites on a shared IP directly. Plain protocol links and `.sub` files do not carry routing rules. A router needs its own policy.
- AmneziaWG routes by IP only. The large profile can exceed mobile route limits. Use the compact file or QR and, if supported, import `/root/veiltrium/ru-ip-list.json` as [site exclusions in AmneziaVPN](https://docs.amnezia.org/documentation/instructions/vpn-split-tunneling/). The separate list covers IPv4 only.
- [RIPEstat](https://data.stat.ripe.net/docs/data-api/api-endpoints/country-resource-list) records resource allocation. Physical location and CDN routing can differ. Direct connections expose your normal IP to the destination and are outside the server’s traffic counters and quotas. DNS, local networks and application-specific settings may follow different rules.
- The installer refreshes the snapshot on a run after seven days. It accepts a new snapshot up to 14 days old, checks prefix ranges and size, and uses a validated cached copy for up to 45 days if the service is unreachable. The lookup runs alongside service setup. If there is no usable snapshot and the request times out or the service fails temporarily, it retries once after two seconds. Without a verified list, new profiles use a full tunnel. The panel shows the date. Reimport to refresh a local file.

- If the connection degrades after a few minutes in VPN (TUN) mode on a phone, try the app's proxy mode or turn off sniffing.
- For Reality keep `fp=chrome`, do not enable TCP Fast Open, do not use `fp=random`.
- Copy links without passing them through chat apps or Markdown renderers, which break `&` and `_`.

#### AmneziaWG split profile on a Linux client

For large `.awg.ru.conf` files, `awg-quick` can take a long time to add routes one by one. [tools/awg-linux.py](tools/awg-linux.py) loads the same routes in a batch. Download the file from the panel, keep it private, and run these commands **on the Linux client** from a copy of this repository. Replace the filename with your own.

```bash
chmod 600 awg-alice-ru.conf
sudo python3 -I tools/awg-linux.py up awg-alice-ru.conf
# Disconnect
sudo python3 -I tools/awg-linux.py down
```

Requires Python 3, `iproute2`, `resolvconf`, [`awg` and `awg-quick`](https://github.com/amnezia-vpn/amneziawg-tools) and an AmneziaWG 3.1 kernel module or `amneziawg-go`. The tool manages one `awg-vt-ru` interface. It rejects full profiles, removes its changes on a route conflict, and leaves more specific existing routes in effect. It does not provide a kill switch. Start with a trusted, freshly exported profile. For `awg-quick`, rename older `vt-*.conf` files to `awg-*.conf` with a basename of at most 15 characters. On Ubuntu 26.04, systemd-networkd can assign an extra address to a `vt-*` interface.

<details>
<summary>AWG Manager and sing-box compatibility</summary>

- **Hysteria 2.** AWG Manager deliberately drops `pinSHA256` from `hysteria2://` links and imports them with `insecure=true`, i.e. **without any certificate check**. Instead, use section 6 of `/root/veiltrium/client.txt`: a sing-box JSON block with `certificate_public_key_sha256`, imported as a server group (sing-box JSON). The router's sing-box build (`1.15.0-alpha.12-awgm.33`) enforces the pin, including over QUIC; CI checks this with the same build. `keenetic-vpn-probe.sh --check-awg` shows whether the router's config actually pins the key.
- **VLESS Reality.** The `vless://` link imports as is (`fp=chrome`, `flow=xtls-rprx-vision`).
- **TrustTunnel.** The `tt://` link carries the certificate. AWG Manager verifies it, but uses HTTP/2 only.
- **Other sing-box clients.** Use the JSON outbounds from the client file. `certificate_public_key_sha256` is the base64 SHA-256 of the public key (SPKI), which is not the same value as Hysteria's hex `pinSHA256`.

</details>

## Moving to a new server and standby servers

An encrypted export carries the node keys and client credentials to the new VPS. Download the updated profiles from the new server after import. **Replace the whole AmneziaWG split profile.** Its `AllowedIPs` exclude the server address and the new uplink may require a different MTU. Editing only `Endpoint` can route a connection to the new server into its own tunnel.

```bash
bash veiltrium.sh --export /root/node.vt        # old server; asks for a passphrase (12+ characters)
scp /root/node.vt root@NEW_IP:/root/
bash veiltrium.sh --import /root/node.vt        # new server; a normal install that starts from the export
```

For automatic failover in sing-box, deploy the second VPS from an export. Set `STANDBY_HOSTS=<second VPS IPv4>` on the primary server, run the installer again and import the new JSON. The `auto` group selects Hysteria 2 or VLESS Reality across available servers. While active, sing-box checks the routes every minute with a standby and every three minutes on a single server. New connections can use the next working route. Open connections may need to reconnect. AmneziaWG and TrustTunnel CLI profiles contain one server per file. Save a separate profile from the second VPS to switch manually.

<details>
<summary>Export, import and standby details</summary>

- The export holds the Hysteria, Reality and TrustTunnel keys, passwords and certificates, the server names, the added clients and the probe key. It is a tar of a fixed list of files encrypted with `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256` (the file is plain openssl output, mode 600, never overwritten). Anyone with the file and the passphrase owns the node: keep them apart and delete the file afterwards.
- The export includes AmneziaWG keys, addresses and peer states. Import checks them against the registry. The new server refreshes its own RU list.
- Without a terminal give the passphrase in `VT_EXPORT_PASSPHRASE` / `VT_IMPORT_PASSPHRASE` (the script removes it from its environment at once).
- The import checks the file name by name (regular files from the fixed list only, sizes, SHA-256 manifest, the exact format of every state file, certificate and key pairs) before it places anything. It runs only on a server with no node, or with the same node (a standby copy being refreshed); a different node is refused.
- A fresh server gets a new panel password and detects the country for its label. The installer keeps the exported protocol ports. Reserve manual `REALITY_PORT`, `TT_PORT` or `AWG_PORT` changes for a move. Keep the ports identical on a standby.
- `STANDBY_HOSTS` stores up to three comma-separated public IPv4 addresses. Use `none` to clear the list. The client file contains separate Hysteria 2, VLESS and TrustTunnel links. The sing-box feed includes Hysteria 2 and VLESS. The `.sub` file contains VLESS only. Refresh the standby copy after changing clients or keys.

</details>

### Connection health and device setup

The web overview separates service status, Globalping address reachability and actual home-network tunnel transfers. Every result has a timestamp. Address evidence expires after 12 hours; home probes after `MTS_MAX_AGE_DAYS` (14 days by default). A TCP reply is not proof of a working VPN, and a missing reply alone does not prove a block. The overview suggests diagnostics, another address check, a router probe or device setup.

The four steps are device, app and routing, import, then a browsing and download check. The panel covers Android, iOS, Windows, macOS, Linux and Keenetic. The final checkboxes record your observations in the current tab. The server cannot verify a phone’s routing choices.

### Checking standby state

On the standby server run:

```bash
veiltrium standby-receipt
```

Paste the full `vt-standby-1|…` line into the primary panel: Overview → Standby state → Check / instructions. Terminal equivalent:

```bash
veiltrium verify-standby 'vt-standby-1|…'
veiltrium standby-status
```

Both servers need a script version that supports these commands. The standby must come from the same node export with the shared probe key, and its address must appear in the primary's `STANDBY_HOSTS`. A receipt contains no credentials: HMAC with the shared key authenticates both its snapshot and its fingerprint. It is a statement by a holder of that key, not independent server attestation.

The snapshot covers client credentials, status and limits, certificates, protocol server names and ports. For AmneziaWG it also covers keys, tunnel addresses, the configured service state and the peer list. Server addresses, node labels, panel admin accounts, statistics ports, counters, uplinks, MTU and RU routes are local to each host and excluded from the comparison. A match confirms **the saved configuration at the time of the snapshot**. Refresh it after 24 hours. Test reachability and actual tunnel operation separately. Local changes are detected on the next overview refresh. Invalid signatures, unconfigured addresses, expired or future snapshots are rejected. Older receipts cannot replace newer ones.

Disable, revoke, credential reset and restrictions apply only to the local server. Old credentials may keep working on a standby. The panel warns before these changes. Export the primary to a new encrypted archive, copy it to the standby and run `bash veiltrium.sh --import /root/node-backup.enc` there; then generate and verify a new receipt. Exports with changed main-client shared credentials may require a clean target under the existing import identity rules. Reimport device profiles after port or server-name changes.

Traffic quotas are **per server**, without a shared counter or automatic synchronization. Timers may independently disable a client for quota or expiry; that also changes the compared state.

## Settings

Optional settings are environment variables written before the command: `VAR=value bash veiltrium.sh`. Most are saved, so later runs keep them.

<details>
<summary>All settings</summary>

| Variable | Default | Meaning |
|---|---|---|
| `REALITY_CANDIDATES` (old name `MASK_SITES`) | built-in list of 10 sites | Reality candidates; saved; `default` restores the built-in list |
| `REALITY_SNI` | – | use exactly this Reality site (checked first) |
| `HY2_SNI` | chosen separately | Hysteria SNI and certificate name; saved; `auto` picks a new independent name |
| `TT_SNI` | chosen separately | TrustTunnel hostname and certificate name; saved; `auto` as above |
| `HY2_MASQUERADE_URL` | `auto` (`https://<Hysteria SNI>`) | page served to HTTP/3 probers; saved |
| `REALITY_ENABLE`, `TT_ENABLE` | `1` | `0` turns VLESS Reality or TrustTunnel off |
| `HY2_PORT` | `443` | Hysteria UDP port; an existing node keeps its port |
| `REALITY_PORT`, `TT_PORT` | `443`, `8443` | Preferred Reality TCP and TrustTunnel TCP+UDP ports. A new node picks a free fallback for a busy default. A conflict with an explicit or saved port stops installation. |
| `AWG_ENABLE` | unset | New nodes with TUN try AmneziaWG. Upgrades keep the previous state. `1` requires a successful installation, `0` disables the service. |
| `AWG_PORT` | auto | Free UDP port, saved on success. Explicit range 1024–65535. |
| `AWG_MTU` | `auto` | Smaller of 1380 and uplink MTU minus 128. Manual values 1280–1420 must fit that uplink. |
| `RU_BYPASS` | `1` on new nodes | `0` uses a full tunnel. Saved per node. |
| `REALITY_FP` | `chrome` | TLS client fingerprint in the VLESS link |
| `PUBLIC_IP` | detected | server address for the links (behind NAT) |
| `SUB_DOMAIN`, `SUB_PORT` | opt-in, `9443` | `auto` accepts Let’s Encrypt terms for IPv4 HTTPS, a hostname uses your domain, `none` revokes all links |
| `SUB_CERT`, `SUB_KEY` | Let’s Encrypt paths | custom domain only, certificate chain and key, only paths are saved |
| `PANEL_ENABLE`, `PANEL_PORT` | `1`, `2096` | `0` turns the web panel off; the panel's port on `127.0.0.1` (saved) |
| `PANEL_VPN` | `1` | `0`: the panel through the SSH tunnel only, no admin VLESS profile (saved) |
| `GLOBALPING` | `1` | `0` turns off the check from Russian networks (it sends the server's address to Globalping); saved |
| `RU_BLOCKLISTS` | itdoginfo `Categories/block.lst` | URLs of RKN block lists (domains, one per line) |
| `NODE_NAME` | the server's country | node name in client apps, `Veiltrium-<NODE_NAME>`; saved; `auto` detects the country again, `none` gives just `Veiltrium` |
| `STANDBY_HOSTS` | none | up to 3 standby server addresses; saved; `none` clears (see above) |
| `SCANNER_BLOCK` | `1` | `0` turns the scanner blocklist off |
| `ALERT_TG_TOKEN`, `ALERT_TG_CHAT`, `ALERT_WEBHOOK` | none | alert channels; saved; `none` clears (see Alerts) |
| `VT_AUTO_REBOOT`, `AUTO_REBOOT_TIME` | `1`, `01:30` | a **new** node reboots right away if updates need it; nightly reboot time |
| `VT_RECONFIGURE` | `0` | `1` issues new passwords, keys and certificates, for the added clients too (all clients must be updated) |
| `VT_YES` | – | `1` answers the `--update` question; `uninstall` answers the `--uninstall` question |
| `MTS_MAX_AGE_DAYS` | `14` | home-network probe results older than this are ignored |

`HY2_RECONFIGURE` and `HY2_AUTO_REBOOT` still work as old names of `VT_RECONFIGURE` and `VT_AUTO_REBOOT`.

</details>

## Security model

- **Firewall (nftables, `inet veiltrium` table).** SSH and the enabled protocol ports, including the AmneziaWG UDP port, are reachable from outside. Enabling subscriptions opens their HTTPS port. In `auto` mode an additional TCP 80 rule lasts only for IP validation and expires within three minutes after a crash. SSH is rate-limited. The scanner list applies to the VPN ports. The list refreshes weekly. Other tables, including fail2ban, are preserved.
- **Egress isolation.** The proxy users cannot connect to server addresses, private ranges or SMTP port 25. An unprivileged user runs the AmneziaWG service. A short privileged step creates the interface. Forwarding is restricted to the configured uplinks and blocks access to the host, other peers and private networks.
- **SSH.** Hardened (`MaxAuthTries`, `LoginGraceTime`, `MaxStartups`, verbose logging) **without** disabling password or root login. This is by design; brute force is handled by nftables limits, fail2ban and OpenSSH `PerSourcePenalties`.
- **Updates.** Unattended security upgrades with a nightly reboot window. `needrestart` is told never to restart the proxies, so a library update does not drop clients.
- **Secrets.** Root-only state files (`0600`). Connection details are printed to the terminal and saved to `/root/veiltrium/client.txt`, never into the install log. Reports and probe results contain no secrets.
- **Crash safety.** Proxy and firewall changes are transactions: backup, pending marker, real client check, then commit. Rollback happens through the EXIT trap (errors, Ctrl+C, SIGTERM), a systemd watchdog timer (SIGKILL or a hung run), and `veiltrium-recover.service` at boot (power loss). The firewall checkpoint follows the last confirmed protocol state, so one failed protocol does not undo another's successful change.

<details>
<summary>Self-signed certificates: what they do and do not give you</summary>

Without a domain, Hysteria 2 and TrustTunnel use self-signed certificates.

- **They are secure only when the client really checks them.** A Hysteria client must pin the certificate (`pinSHA256`, or `certificate_public_key_sha256` in sing-box). A TrustTunnel client must trust only the embedded certificate.
- **A client that sets `insecure=true` without a pin accepts any certificate.** An interceptor can then read the password.
- **A self-signed certificate never looks like the real site it is named after.** An active prober can tell. Only VLESS Reality shows a prober the genuine certificate of a real site. The Hysteria HTTP/3 masquerade page is served behind the self-signed certificate.
- Hysteria's built-in ACME cannot obtain IP-address certificates (no ACME profile support), and its challenges need port 80 or TCP 443, which Reality uses. So self-signed with pinning is the only supported mode.

</details>

## Reference

Longer reference material; every topic is collapsed below.

<details>
<summary>Installing on a fresh VPS</summary>

On the server, as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/Vanilla-SilQ-HD/Veiltrium/main/veiltrium.sh
bash veiltrium.sh
```

Or copy it from your computer:

```bash
git clone https://github.com/Vanilla-SilQ-HD/Veiltrium.git
scp Veiltrium/veiltrium.sh root@SERVER_IP:/root/
ssh root@SERVER_IP "bash /root/veiltrium.sh"
```

At the end the run prints, and saves to `/root/veiltrium/client.txt` (root only):

- a `hysteria2://` link and a sing-box outbound with key pinning;
- a `vless://` link and a sing-box outbound;
- a `tt://` link;
- a sing-box JSON block for AWG Manager (section 6).

For example, to copy a link from PowerShell:

```powershell
ssh root@SERVER_IP "grep -m1 '^vless://' /root/veiltrium/client.txt" | Set-Clipboard
```

</details>

<details>
<summary>Re-running the installer and migrating from hy2-secure-install</summary>

Re-run the same command to update or repair a node:

```bash
ssh root@SERVER_IP "bash /root/veiltrium.sh"
```

A plain re-run:

- keeps every password, key, UUID, shortId, certificate, server name and link;
- rewrites configs only with identical content, so no service restarts and active connections stay up;
- never reboots a working node (it reports a pending reboot; the nightly window applies);
- restores the settings of any interrupted earlier change first.

**Nodes installed by `hy2-secure-install.sh`** (the project's earlier name, up to `v2026.10.13.1`) move to the Veiltrium names on their first run of `veiltrium.sh`:

- `/etc/hy2-secure` to `/etc/veiltrium`, `/var/lib/hy2-secure` to `/var/lib/veiltrium`;
- root's files to `/root/veiltrium/` (`client.txt`, `clients/`, `probe.env`, `panel.txt`);
- the firewall table `inet hy2fw` to `inet veiltrium`, the helper units and drop-ins (`veiltrium-scanner-block`, `veiltrium-recover`, sysctl, SSH, fail2ban, needrestart, apt) to their `veiltrium` names;
- keys, passwords, certificates, clients and links stay as they are; the three proxy services restart once (the comments in their configs change), so connected clients reconnect within seconds;
- the old files are removed at the end of the run. Results of an older `keenetic-vpn-probe.sh` are still accepted.

Maintenance modes take the installer's lock and wait up to 90 seconds for it. `--diagnose` and `--dry-run` change nothing on the server.

```bash
bash /root/veiltrium.sh --diagnose            # check the node, change nothing
bash /root/veiltrium.sh --diagnose --json /root/diag.json
bash /root/veiltrium.sh --dry-run             # what --reselect-reality would choose, change nothing
bash /root/veiltrium.sh --check-russia        # do Russian networks reach this server? (Globalping)
bash /root/veiltrium.sh --help
```

</details>

<details>
<summary>Clients, reset, limits and expiry</summary>

`main` is the initial client. Added clients have separate Hysteria and TrustTunnel credentials, a VLESS UUID and their own AmneziaWG keys if enabled.

```bash
bash /root/veiltrium.sh --add-client anna      # prints the details, saves /root/veiltrium/clients/anna.txt
bash /root/veiltrium.sh --list-clients
bash /root/veiltrium.sh --show-client anna
bash /root/veiltrium.sh --remove-client anna
bash /root/veiltrium.sh --reset-client anna    # new credentials, same name
```

- Names: 1-32 characters, `a-z`, `0-9`, `_` and `-`, starting with a letter or digit; `main` is the first client.
- A client change updates the registry and enabled server configurations together. The affected services restart. The installer checks the proxies and the AmneziaWG listener and peer set. Failed checks restore the previous settings.
- Hysteria uses a password per client (`user:password`). A node installed before this version has one shared password. Its first `--add-client` switches it, so the main client's Hysteria link and JSON change once; its VLESS and TrustTunnel links stay the same.
- A plain re-run keeps every client and their links. If a server name or certificate changes, their detail files are rewritten with the new links.
- `veiltrium qr NAME` writes to the terminal only, because the links hold secrets.

**Resetting credentials.** `--reset-client NAME` replaces one added client’s credentials, including its AmneziaWG keys. Import the replacement profile on that device. Other clients keep their credentials. `VT_RECONFIGURE=1 bash veiltrium.sh` changes the entire node, including `main` and every added client.

**Limits and expiry.** An added client (never `main`) can have a traffic limit, an expiry date and a periodic reset, and can be switched off without being deleted.

```bash
bash veiltrium.sh --set-client anna --limit 50G --expires 2027-01-31 --reset monthly
bash veiltrium.sh --set-client anna --limit none --expires none --reset none
bash veiltrium.sh --disable-client anna        # its credentials stop working; the client stays
bash veiltrium.sh --enable-client anna
bash veiltrium.sh --enforce                    # apply limits and expiry now
veiltrium limit anna --limit 50G               # the short command: limit, disable, enable
```

- `--limit SIZE|none` accepts bytes or decimal units `K`, `M`, `G` and `T`, up to 10^15 bytes. Counted traffic includes upload and download through the enabled protocols in the current period.
- `--expires YYYY-MM-DD|none`: a real calendar date (UTC); the client works through the end of that day.
- `--reset none|daily|weekly|monthly`: when the usage starts again from zero (UTC: every day, every Monday, the 1st of the month). With `none` the usage is counted from the moment a limit is set.
- Disabled clients are removed from proxy configurations and the active AmneziaWG peer set. The file retains the `DISABLED` reason. The list shows `manual`, `quota` or `expired`. Re-enabling keeps keys unless you reset them.
- The traffic timer (every 5 minutes) reads the counters and, only when some client must change, runs `--enforce`: it stops clients that reached their quota or expired, and brings back clients that were stopped by a quota or expiry that no longer applies (a new period, a higher limit, a later date). All changes of one run are one change: configs, restart, then real clients check that the main client works, every client that should work does, and every stopped client no longer connects; otherwise the previous settings come back (the timer then waits an hour before trying again). A manual `--disable-client` is never lifted by the timer; `--enable-client` refuses while the quota is used up or the date has passed and tells you what to change. Nothing runs during a Reality trial or an interrupted change.
- Each state change is written to the audit log (`client-disabled`, `client-enabled`) and sent to the alert channels, for example `client anna disabled: quota 50 GB reached`. Changing only the settings of a client that stays in its state restarts nothing.

</details>

<details>
<summary>Traffic counters</summary>

Veiltrium shows bytes sent (`up`) and received (`down`) per client and protocol, along with the last activity time. The AmneziaWG service updates local counters every two seconds. The collector accounts for service restarts. Direct connections bypass the server and do not count towards a quota.

```bash
bash /root/veiltrium.sh --traffic            # a table; --json - for JSON
bash /root/veiltrium.sh --traffic-reset      # all counters to zero
```

- The proxies count themselves; nothing sits in the data path. Hysteria (`trafficStats`), Xray (`StatsService`) and TrustTunnel (`per_client_metrics`) each expose a statistics endpoint on `127.0.0.1` only, with a port of its own (Hysteria also a secret), saved in the protocol's state file. The firewall keeps the proxies away from the server's own addresses, so clients cannot reach these endpoints through the tunnel.
- `veiltrium-traffic.timer` reads them every 5 minutes and right before any restart of a service (a restart resets the proxies' own counters), and adds the numbers to `/var/lib/veiltrium/traffic.json` (root only): totals per client and protocol, and per day for the last 90 days. No secrets and no client addresses are stored there. A client that is removed takes its counters with it.
- The clients' JSON (`--list-clients`, `--show-client` with `--json -`) carries `traffic` per client, and `--status` the totals.
- A node installed before this feature gets the endpoints on its next run of the installer: Hysteria, Xray and TrustTunnel restart once for that, then re-runs change nothing again. Traffic before that run is not counted.
- Not counted: what moved between the last reading and a crash or a reboot (at most 5 minutes).

</details>

<details>
<summary>Web panel</summary>

Every node gets a small web panel: an overview of the node and its protocols, and the clients with their links, QR codes and the AWG Manager JSON; clients can be added, revoked, reset, limited and disabled there. The interface is available in English and Russian.

```bash
ssh -N -L 2096:127.0.0.1:2096 root@SERVER_IP     # keep it open, then browse to http://localhost:2096/
```

- The password is printed at the end of the install and kept in `/root/veiltrium/panel.txt` (root only). `bash /root/veiltrium.sh --panel-password` sets a new one and signs everybody out.
- **Nothing new is open on the internet.** The panel listens on `127.0.0.1` only. The proxies cannot reach it (the firewall keeps them off the server's own addresses), and the panel itself has no internet access (systemd `IPAddressDeny`).
- **Two ways in.** The SSH tunnel above, or, by default (`PANEL_VPN=1`), a separate VLESS Reality profile only for the admin: it is in `/root/veiltrium/panel.txt`, not in any client's files. Connect with it in a VPN app and open `http://SERVER_IP:2096/`; the password is still asked. Xray sends that profile's TCP connections to the panel's port (to whatever address) to the panel, from the source address `127.0.0.2`; the firewall lets Xray reach `127.0.0.1:2096` from that address only. So no client profile, no other protocol and nobody on the internet gets to the panel, and no new port is open. The profile works as a normal VPN profile too. Open that address only while the profile is connected: without it the browser goes to the server's address over the open network in plain HTTP, and anyone on the way could answer with a fake page (the SSH tunnel has no such case: `localhost` never leaves the computer). `PANEL_VPN=0` removes the profile (saved); turning it on again gives a new one.
- **No privileges in the web process.** `veiltrium-panel` (Go, one static binary with the interface embedded) runs as its own user in a systemd sandbox. Every action goes over a unix socket, open only to that user's group, to a root helper that systemd starts per request: this installer in `--helper` mode, which accepts a fixed list of requests (status, list, show, add, remove, reset, set, disable, enable, audit, check-russia) with checked names and runs the same tested code as the command line.
- Web rules: a session cookie (`HttpOnly`, `SameSite=Strict`), a custom header and same-origin check on every change, only `localhost` and the server's own IP address as host names (no DNS rebinding), a strict Content Security Policy with no external resources. After 5 failed logins every further failure pauses all logins: 1, 2, 4 minutes and so on, up to an hour; the pause stays at an hour; a successful login or a day without failures starts the count again.
- Each `panel-v*` release for this version contains separate `veiltrium-panel` and `veiltrium-node` programs. The installer verifies each SHA-256 digest. `PANEL_ENABLE=0` disables the web panel. The `veiltrium-node` program can still run AmneziaWG and prepare direct routes.
- The command line has the same machine interface: `--status`, `--list-clients`, `--show-client NAME`, `--add-client NAME`, `--remove-client NAME`, `--check-russia`, `--diagnose` and `--dry-run` take `--json -`.

</details>

<details>
<summary>Alerts</summary>

Off by default. With a channel set, the server tells you when something breaks; it only sends out, nothing listens.

```bash
ALERT_TG_TOKEN=123456789:AAH... ALERT_TG_CHAT=123456789 bash veiltrium.sh   # Telegram bot (from @BotFather) and the chat id
ALERT_WEBHOOK=https://example.com/hook bash veiltrium.sh                     # or a webhook: JSON POST {node, server, event, text, time}
bash veiltrium.sh --test-alert                                               # a test message; reports per channel
ALERT_TG_TOKEN=none ALERT_WEBHOOK=none bash veiltrium.sh                     # turn off
```

- Standby snapshot alerts run every five minutes while an alert channel is configured: `unverified` (no authenticated snapshot), `changed` (saved state differs), `stale` (matching snapshot older than 24 hours), and recovery to `matching`. This compares snapshots, not live connectivity. Refresh receipts manually; there is no cross-server credential sync. Each channel is notified once per state change; only failed channels are retried on subsequent checks. Initially matching and removed servers stay quiet. Channel changes start a fresh notification history; disabling all channels clears it.
- Settings are validated strictly, saved in `/etc/veiltrium/alerts.env` (root only, 600) and kept on later runs. The token is never printed back (only `123456789:****`) and not written to the install log. It reaches `curl` through its config on stdin, so it is not on any command line. Note that a variable typed in the shell stays in your shell history.
- Events, each sent once per change: a proxy service not active in 2 checks in a row (`veiltrium-watch.timer`, every 5 minutes, exists only while a channel is set) and again when it recovers; the check from Russia reaching `bad_streak` 2 (with the hint to move to a new server or use a standby address) and again when it is reachable; a rollback (an install run or a client change that did not pass its checks and was restored).
- A failed delivery goes to the journal (`journalctl -t veiltrium-alert`) and never stops anything. The messages hold the node name, the server address and a short hint; no secrets.

</details>

<details>
<summary>Updates</summary>

```bash
bash veiltrium.sh --check-update      # is a newer release out? (--json - for JSON); no changes
bash veiltrium.sh --update            # download it, check it, ask, then run it as a normal install
```

- Both commands use the GitHub Releases API and `jq` to find the newest published, stable installer (`vYYYY.MM.DD[.N]`). They ignore tags still in CI, drafts, prereleases and panel releases. If an upload is missing or still returns 404, the previous complete release remains available.
- For a newer release, both commands download `veiltrium.sh`, `veiltrium.sh.sig` and `SHA256SUMS` into a private directory. They verify the hashes, the OpenSSL signature with the public key built into the installer, the script version and Bash syntax before offering an update. A failed API request or integrity check stops the command.
- `--check-update` removes the downloads without running the script. `--update` shows `current -> new` and asks you to type `yes` (`VT_YES=1` skips the question). It runs the verified copy as a normal installation, keeping your keys, passwords and clients. See [RELEASING.md](RELEASING.md) for signing details.

</details>

<details>
<summary>Audit log</summary>

Every action that changes the node adds one line to `/var/log/veiltrium/audit.log` (directory `750`, file `640`, root only; logrotate keeps six monthly files): time (UTC), source (`cli`, or `panel` for the web panel), action (`install`, `import`, `export`, `add-client`, `remove-client`, `reset-client`, `set-client`, `disable-client`, `enable-client`, `enforce`, `client-disabled`, `client-enabled`, `panel-password`, `traffic-reset`, `uninstall`), target (a client name or a file name) and the result (`ok`, `rolled-back` or `failed`). No secret is ever written.

```
2026-10-20T09:14:02Z source=panel action=add-client target=anna result=ok
```

```bash
bash /root/veiltrium.sh --audit          # the last 50 lines
bash /root/veiltrium.sh --audit 200
bash /root/veiltrium.sh --audit --json - # a JSON array
```

</details>

<details>
<summary>Uninstalling</summary>

```bash
bash /root/veiltrium.sh --uninstall      # asks you to type "uninstall"; VT_YES=uninstall answers it without a terminal
```

It lists what it will remove and waits for the word. It then stops and removes the proxy services and AmneziaWG, the panel and its helper, every `veiltrium-*` unit and timer, the programs it installed (`hysteria`, `xray`, `trusttunnel_endpoint`, `veiltrium-node`, `veiltrium-panel`, `veiltrium-recover`, `veiltrium-scanner-block`), the settings and state (`/etc/hysteria`, `/usr/local/etc/xray`, `/etc/trusttunnel`, `/etc/veiltrium`, `/etc/veiltrium-panel`, `/var/lib/veiltrium`, `/usr/local/lib/veiltrium`), the install log, the needrestart override, the firewall table `inet veiltrium`, its lines in `/etc/nftables.conf` (the file is edited and checked with `nft -c` first; the other lines stay, and if nothing else was in it, the original saved at install time comes back) and the service users. **`/root/veiltrium` goes too**: it holds the client details, the probe profile and the panel password. After the uninstall everything but SSH is reachable again unless another firewall is in place.

It never touches what protects the server by itself: the SSH settings (`/etc/ssh/sshd_config.d/00-veiltrium-hardening.conf`), fail2ban (`/etc/fail2ban/jail.d/veiltrium-sshd.local`), automatic updates (`/etc/apt/apt.conf.d/52veiltrium-unattended-upgrades`, `20auto-upgrades`), journald (`/etc/systemd/journald.conf.d/50-veiltrium.conf`) and the kernel hardening (`/etc/sysctl.d/99-zz-veiltrium-hardening.conf`, `/etc/modules-load.d/veiltrium-bbr.conf`); nor the packages, nor the audit log. The last lines of the output name the ones that still exist so you can remove them by hand. A second run reports that there is nothing to remove.

</details>

<details>
<summary>Managing the Reality SNI</summary>

The Reality site is chosen on a new node, and only changes when you ask for it:

```bash
bash /root/veiltrium.sh --dry-run             # see the scores first
bash /root/veiltrium.sh --reselect-reality    # re-evaluate and switch if clearly better
REALITY_SNI=www.example.com bash /root/veiltrium.sh --reselect-reality
```

**How a site is evaluated.**

- Direct checks:
  - DNS gives only public IPv4 addresses;
  - on every address (up to 4): TLS 1.3 with X25519, ALPN h2 and a certificate valid for the name;
  - at least 2 of 3 HTTPS handshakes over h2 succeed.
- Then a throwaway Reality server with the node's own keys runs on loopback, so the live service is not touched, and is tested with a real client:
  - at least 2 of 3 requests through the tunnel succeed;
  - a prober without the key must receive the site's real certificate.

**Score** (lower is better): TLS median + spread + 250 × TLS failures + Reality median + 250 × Reality failures, −200 for a verified home-network success, +600 for a verified home-network failure. Ties keep the list order. The current site stays unless another one is better by more than max(50, 25 %).

**On a switch, only the `sni` / `server_name` of the VLESS link changes.** UUID, keys and shortId stay, and Hysteria and TrustTunnel are not touched. If the new site fails on the live port, the previous config comes back (exit code 2).

**Trial from home.** `--trial-reality` adds extra server names for a limited time through a runtime drop-in and a timer. A reboot also ends it. While it runs, a prober using a trial name sees the production site's certificate, so keep trials short.

```bash
bash /root/veiltrium.sh --trial-reality www.example.com --trial-minutes 30
bash /root/veiltrium.sh --trial-stop
```

</details>

<details>
<summary>What Russia sees: RKN list, Globalping, 6-hour check</summary>

A check from a European server says nothing about a home provider in Russia. The installer therefore checks the following by itself:

- **Server names on the RKN block list.** The list is downloaded at every site choice (`RU_BLOCKLISTS`, by default itdoginfo's curated `Categories/block.lst`: RKN blocks only, without the sites that geoblock Russians themselves, which do not matter for Reality). A candidate on it is never chosen as the Reality site or as a Hysteria / TrustTunnel name; `--diagnose` warns if a name in use is on it.
- **Is the server's address reachable from Russia?** At the end of every install, in `--diagnose`, with `--check-russia` and with the panel's *Check now* button, [Globalping](https://globalping.io) probes in Russian networks (two at MTS, two at Rostelecom, four more anywhere in Russia) ping the address and connect to the Reality and TrustTunnel TCP ports. No answer from any of them means the address is blocked: ask the hoster for another one. The result is kept in `/var/lib/veiltrium/russia.json` and shown in the panel.
- **The check repeats every 6 hours** (`veiltrium-russia-check.timer`, started 20 minutes after boot, with a random delay; output in the journal) while `GLOBALPING` is on. `russia.json` keeps `bad_streak`, the number of checks in a row that were `partly` or `blocked` (a `reachable` check resets it; a check Globalping did not answer changes nothing). From 2 in a row, `--status` warns that the address is not reachable from Russia: consider moving to a new server or switching clients to a standby address.
- The server's address goes to Globalping's public measurement service. `GLOBALPING=0` (saved) turns the automatic check off; `--check-russia` still runs on request.
- Neither check sees whether DPI lets a protocol through: that shows only in a real client (for example, the tunnel's status in AWG Manager).

</details>

<details>
<summary>Optional: a probe from a Keenetic router (TSPU stall detection)</summary>

`tools/keenetic-vpn-probe.sh` tests every protocol with real clients from the home network itself, through the router's physical WAN, and signs the results for the server (`--import-mts`), where a verified success counts in the Reality site score. It is not needed for a working setup.

Home-network status values on the server: `ok`, `fail`, `degraded`, `stalled`, `route_unverified`, `stale` (older than 14 days) and `untested`. `stalled` means the tunnel connects, but transfers freeze after a few KB (the TSPU 16-20 KB cut-off): the probe got only part of the payload download. Such a result is a penalty in the Reality site score, like `degraded`.

The script runs on the router (POSIX sh, BusyBox) and tests each server through the physical WAN. It uses temporary clients with a local SOCKS port only: no TUN, no routes, no firewall changes, and AWG Manager keeps running.

The examples use the Entware SSH server on the router (often port 222); adjust address and port.

1. Each install writes a probe profile `/root/veiltrium/probe.env` (contains passwords; keep it `0600`). Copy it to the router, one file per server:

   ```bash
   ssh root@SERVER_IP "cat /root/veiltrium/probe.env" | ssh -p 222 root@ROUTER "mkdir -p /opt/etc/vpn-probe && cat > /opt/etc/vpn-probe/server1.env && chmod 600 /opt/etc/vpn-probe/server1.env"
   curl -fsSLO https://raw.githubusercontent.com/Vanilla-SilQ-HD/Veiltrium/main/tools/keenetic-vpn-probe.sh
   scp -O -P 222 keenetic-vpn-probe.sh root@ROUTER:/opt/bin/
   ```

2. On the router, install the tools and run the probe. Pass your physical WAN interface; PPPoE is usually `ppp0`.

   ```sh
   opkg update && opkg install tcpdump jq curl
   ip -4 route get SERVER_IP; ip -4 rule show
   sh /opt/bin/keenetic-vpn-probe.sh --all --check-awg --wan ppp0 --output /opt/tmp/vpn-probe.json
   ```

   Options: `--reality`, `--hysteria`, `--trusttunnel`, `--trial-sni a,b`, `--runs N`, `--payload-bytes N`, `--payload-url URL`, `--profile FILE`, `--profile-dir DIR`, `--singbox PATH`, `--tt-client PATH`, `--help`.

3. Import the result on each server:

   ```bash
   ssh -p 222 root@ROUTER "cat /opt/tmp/vpn-probe.json" | ssh root@SERVER_IP "bash /root/veiltrium.sh --import-mts -"
   ```

**What counts as proof.**

- A result counts only with `route: verified`: packets from the test client's own sockets were seen leaving through the physical WAN (tcpdump, with conntrack for NAT).
- Anything else is `route_unverified` and does not count. That includes a VPN interface given as the WAN, a local redirect, or missing evidence.
- A single success does not prove that DPI is bypassed.

**Signatures.**

- Results are signed with HMAC-SHA256 using the server's probe key.
- Each server's lines are bound by a signed header (count and hash) and a run id. Changed, dropped, foreign, old or replayed results are rejected.
- A signature proves which profile produced a result, not where the probe ran. That is what the route evidence is for.

</details>

## Development

Edit `installer/` and its ordered `modules.txt` manifest, then run `python3 tools/build-installer.py`. Commit the generated `veiltrium.sh` alongside its sources. `python3 tools/build-installer.py --check` detects drift. The server needs only the generated script. The `node/` module manages AmneziaWG and RU routing. The `panel/` module contains the Go API and Svelte application. The two components share a release tag and have independent checksums. See [RELEASING.md](RELEASING.md).

## Tests

Three levels:

| Change | Checks |
| --- | --- |
| Documentation, translations, web interface | **FAST** checks generated installer consistency, ShellCheck, Bash, Go, the web build and browser tests |
| Panel API/helper, client operations, CI/test configuration | **INTEGRATION** on Ubuntu 24.04 with real clients, AmneziaWG routing and isolation, panel permissions and standby state |
| Installer modules and generator, `node/`, Keenetic probe, release packaging | **FULL** on both OS versions, including failures, recovery and legacy upgrades |

- FAST (`fast.yml`) runs on PR updates and pushes to `main`. Work-branch pushes and tags do not duplicate the PR run; `tests/fast.sh` builds/tests the panel once.
- CI allows up to three attempts for transient network failures during APT index refresh, Chromium system dependency setup and individual release requests. Tests, builds and signing run once. See [temporary failures](RELEASING.md#temporary-failures).
- `integration.yml` selects checks from the complete PR diff, including deletions and renames, and also runs weekly to catch changes in external sites and lists. Unknown code paths require FULL. An installer-change draft runs INTEGRATION; marking it Ready for review starts FULL. Updating a ready PR cancels the obsolete run and checks the new revision.
- INTEGRATION reuses the FULL tests without lengthy Reality selection, destructive recovery cases, reboot simulation or export/reinstall. Its timeout is 25 minutes; actual time depends on installation and network access. FAST separately covers unit tests and the build. If a change alters a FULL-only test scenario, run FULL manually to validate that scenario; CI plumbing changes alone do not launch it automatically.
- `dependencies.yml` checks every locked npm version against OSV and runs `govulncheck` on PRs, pushes and weekly. Only the documented no-fix `deepmerge 4.3.1` build-only advisory is exempt. Dependabot proposes npm and GitHub Action updates weekly; Actions themselves are pinned by full commit SHA.
- Prepare the final installer version and binary hashes before marking the PR ready. Changing the version or pins selects FULL with `release_panel=true`. This checks the published panel and node against the PR source.
- FULL runs three suites in parallel on each of Ubuntu 24.04 and 26.04. `network` covers services, routing, connections and rollback. `reality` covers site changes, interruption and recovery. `clients` covers accounts, the panel and export through reinstall. Each starts on a fresh machine and checks the final service state. A separate job tests the legacy upgrade. All seven jobs must pass. Parallel installs use more runner minutes and shorten the wait when runners are available.
- Tag the merged PR commit directly. The installer release can reuse the latest successful PR FULL from the same repository if it passed before merge, within 24 hours, on the identical Git tree. All six suites and the upgrade must pass in one attempt with the published components. All four binary hashes must match. A squash merge is fine. Any file change, incomplete evidence or an API error triggers a fresh FULL.
- The release always runs FAST and verifies the signing key. The Actions summary explains the FULL decision. To force a fresh run, set `VT_FORCE_RELEASE_FULL=true` in the repository's Actions variables before pushing the tag. See [Releasing](RELEASING.md#installer-release). Manual checks are independent of release reuse:

  ```bash
  gh workflow run e2e.yml --ref BRANCH -f profile=full -f release_panel=true
  ```

  Manual short check: `gh workflow run e2e.yml --ref BRANCH -f profile=integration`. Upgrade only: `-f profile=full -f only_upgrade=true`. Merging requires green FAST and `CI policy`; important installer changes also require green FULL. Route installer changes through a PR.


Browser regressions (`tests/browser`) exercise the built interface in Chromium on desktop/mobile layouts in EN/RU: four-step setup, disabled accounts, denied/missing/successful clipboard access, shared secret/QR hiding, client switching, JSON downloads and viewport overflow. The browser job reuses FAST's build, mocks API responses with synthetic accounts and retains traces/screenshots only on failure. Locally, build the panel, then run `npm ci --prefix tests/browser`, `cd tests/browser && npx playwright install chromium && npm test`.

<details>
<summary>What FULL covers</summary>

- a fresh install, with the firewall checked from a separate network namespace;
- real clients of all four protocols, AmneziaWG handshake, MTU, forwarding, isolation and key rotation in network namespaces
- the exact router sing-box build;
- fail2ban bans;
- reboot simulation;
- re-runs with live proxy connections and stable AmneziaWG identities
- added clients: real clients on every protocol, a re-run with clients, rollback of a failed change, revocation;
- the web panel: loopback only, out of reach of the proxies, the admin VLESS profile from outside (it reaches the panel and signs in, the main profile and the raw sockets of the services do not; `PANEL_VPN=0` and back), the helper's request rules, login and CSRF rules, a client change through the API, a new password, a re-run that changes nothing;
- rollback: SIGINT, SIGTERM, SIGKILL with the watchdog, a simulated power loss, systemd start failures;
- local test sites for Reality selection (invalid certificate, no HTTP/2, a dead CDN address, timeouts, NXDOMAIN);
- the Keenetic probe under BusyBox with policy routing, redirects, NAT and a VPN given as the WAN;
- a separate upgrade job from an earlier release: it must change nothing in the secrets and links, and its first added client switches Hysteria to per-client passwords.

CI has no Russian home network: everything about reachability from a home provider is a simulation there, and needs the probe on a real router.

</details>

## Known limitations

- **No domain.** Hysteria 2 and TrustTunnel are self-signed; an active prober can see that (see the security model).
- **Pinning depends on the client.** It protects only clients that pin. AWG Manager's link import does not; use the JSON import.
- **The Reality score is measured from the server.** Reachability from a home network needs the Keenetic probe, and a verified route needs `tcpdump` on the router.
- **TrustTunnel HTTP/3 is not available in AWG Manager.** The router imports TrustTunnel as HTTP/2 only.
- **The installer is written for Ubuntu.** Other distributions are not supported.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). A Russian version is in [CHANGELOG.ru.md](CHANGELOG.ru.md).

## License

MIT, see [LICENSE](LICENSE).
