#!/usr/bin/env python3
"""Bring up one Veiltrium split profile with awg-quick and iproute2 on Linux."""
import argparse
from ipaddress import ip_interface, ip_network, IPv4Address
import os
from pathlib import Path
import subprocess
import sys
import tempfile

# systemd-networkd automatically assigns a second IPv4 address to vt-* TUNs.
IFACE = "awg-vt-ru"
OWNER = "veiltrium-split-client"
DNS = "1.1.1.1, 1.0.0.1"
FIELDS = {
    "PrivateKey", "Address", "DNS", "MTU", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
    "H1", "H2", "H3", "H4", "ContentPaddingAddition", "HeaderProtectionKey", "RandomTrailers",
    "PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive", "AllowedIPs",
}


def prepare(text):
    # Only the native awg parser sees the peer configuration. Never pass an
    # imported file to awg-quick, which supports arbitrary shell hooks.
    if len(text) > 1_300_000 or text.count("[Interface]") != 1 or text.count("[Peer]") != 1:
        raise ValueError
    values, native = {}, []
    for line in text.splitlines():
        key, sep, value = line.partition(" = ")
        if line in ("[Interface]", "[Peer]", ""):
            native.append(line)
            continue
        if not sep or key in values or key not in FIELDS or not value:
            raise ValueError
        values[key] = value
        if key not in ("Address", "DNS", "MTU"):
            native.append(line)
    if values.keys() != FIELDS or "%" in values["Address"]:
        raise ValueError
    v4, v6 = map(ip_interface, values["Address"].split(", "))
    mtu = int(values["MTU"])
    if (v4.version, v4.network.prefixlen, v6.version, v6.network.prefixlen) != (4, 32, 6, 128):
        raise ValueError
    if not 1280 <= mtu <= 1420 or values["DNS"] != DNS:
        raise ValueError
    host, port = values["Endpoint"].split(":")
    if not 1024 <= int(port) <= 65535:
        raise ValueError
    endpoint = IPv4Address(host)
    routes = [ip_network(s) for s in values["AllowedIPs"].split(", ")]
    if {r.version for r in routes} != {4, 6} or any(not p.prefixlen or endpoint in p for p in routes):
        raise ValueError
    # Reject truncated lists before installing a partial tunnel. Match the
    # maximum bypass sizes accepted by the server, plus its IPv4 endpoint.
    for family, bits, limit in [(4, 32, 75_000_001), (6, 128, 1_200_000_000 << 80)]:
        total = sum(p.num_addresses for p in routes if p.version == family)
        if not 0 < (1 << bits) - total <= limit:
            raise ValueError
    for target in map(IPv4Address, DNS.split(", ")):
        if not any(target in p for p in routes):
            raise ValueError
    # Do not publish a route until awg has accepted all keys and allowed IPs.
    quick = f"[Interface]\nTable = off\nAddress = {v4}, {v6}\nMTU = {mtu}\nDNS = {DNS}\n"
    source = {4: v4.ip, 6: v6.ip}
    batch = "".join(f"route add {p} dev {IFACE} src {source[p.version]}\n" for p in routes)
    return quick, "\n".join(native) + "\n", batch


def run(*args, data=None):
    subprocess.run(args, input=data, text=True, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("up").add_argument("profile", type=Path)
    sub.add_parser("down")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("run as root on the Linux client")
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        conf = Path(tmp) / (IFACE + ".conf")
        if args.action == "down":
            if Path(f"/sys/class/net/{IFACE}/ifalias").read_text().strip() != OWNER:
                parser.error("the interface belongs to another application")
            conf.write_text(f"[Interface]\nTable = off\nDNS = {DNS}\n")
            run("awg-quick", "down", str(conf))
            return
        with args.profile.open(encoding="ascii") as f:
            quick, native, routes = prepare(f.read(1_300_001))
        conf.write_text(quick)
        run("awg-quick", "up", str(conf))
        try:
            run("ip", "link", "set", "dev", IFACE, "alias", OWNER)
            # Errors from upstream parsers may echo a line containing a key.
            subprocess.run(["awg", "setconf", IFACE, "/dev/stdin"], input=native,
                           text=True, check=True, stderr=subprocess.DEVNULL)
            run("ip", "-batch", "-", data=routes)
        except BaseException:
            run("awg-quick", "down", str(conf))
            raise
        print(f"{IFACE} is up ({len(routes.splitlines())} routes)")


if __name__ == "__main__":
    try:
        main()
    except ValueError:
        sys.exit("Expected a Veiltrium AmneziaWG direct RU .conf profile.")
    except (OSError, subprocess.CalledProcessError) as err:
        sys.exit(f"Could not configure {IFACE}: {err}")
