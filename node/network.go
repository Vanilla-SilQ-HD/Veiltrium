package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const minMTU = 1280
const maxMTU = 1420

func validUplink(name string) bool {
	return deviceName.MatchString(name) && name != tunnelName && name != "lo"
}

func (n network) valid() bool {
	return n.Port >= 1024 && n.MTU >= minMTU && n.MTU <= maxMTU &&
		n.IPv4.Bits() == 24 && n.IPv4 == n.IPv4.Masked() && n.IPv4.Addr().Is4() && n.IPv4.Addr().As4()[0] == 10 &&
		n.IPv6.Bits() == 64 && n.IPv6 == n.IPv6.Masked() && n.IPv6.Addr().Is6() && n.IPv6.Addr().As16()[0] == 0xfd &&
		validUplink(n.Uplink) && (n.Uplink6 == "" || validUplink(n.Uplink6))
}

func address(prefix netip.Prefix, slot int) netip.Addr {
	b := prefix.Addr().As16()
	b[15] = byte(slot)
	return netip.AddrFrom16(b).Unmap()
}

type route struct {
	Dev    string     `json:"dev"`
	Dst    string     `json:"dst"`
	Source netip.Addr `json:"prefsrc"`
	MTU    int        `json:"mtu"`
}

func routes(args ...string) ([]route, error) {
	b, err := exec.Command("ip", append([]string{"-j"}, args...)...).Output()
	if err != nil {
		return nil, err
	}
	var rs []route
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, errors.New("cannot read the host routing table")
	}
	return rs, nil
}

func uplink(ip string) (string, int, error) {
	r, err := routes("route", "get", ip)
	if err != nil || len(r) == 0 || !validUplink(r[0].Dev) {
		return "", 0, errors.New("cannot determine a safe internet interface")
	}
	if strings.Contains(ip, ":") && (!r[0].Source.IsGlobalUnicast() || r[0].Source.IsPrivate()) {
		return "", 0, errors.New("no public IPv6 address")
	}
	ifc, err := net.InterfaceByName(r[0].Dev)
	if err != nil {
		return "", 0, err
	}
	mtu := ifc.MTU
	if r[0].MTU > 0 {
		mtu = min(mtu, r[0].MTU)
	}
	return ifc.Name, mtu, nil
}

// Account for IPv6, UDP, the transport header, 16 bytes of crypto padding
// and 32 bytes of optional content padding. Leave headroom for a second hop.
func chooseMTU(uplinkMTU, override int) (int, error) {
	ceiling := min(uplinkMTU-128, maxMTU)
	if ceiling < minMTU {
		return 0, errors.New("uplink MTU too small for AmneziaWG with IPv6")
	}
	if override != 0 {
		if override < minMTU || override > ceiling {
			return 0, fmt.Errorf("AWG_MTU must be between %d and %d for this uplink", minMTU, ceiling)
		}
		return override, nil
	}
	return min(ceiling, 1380), nil
}

func overlap(p netip.Prefix, rs []route, managed bool) bool {
	for _, r := range rs {
		if (managed && r.Dev == tunnelName) || r.Dst == "default" || r.Dst == "" {
			continue
		}
		q, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			addr, err := netip.ParseAddr(r.Dst)
			if err != nil {
				continue
			}
			q = netip.PrefixFrom(addr, addr.BitLen())
		}
		if q.Bits() > 0 && p.Overlaps(q) {
			return true
		}
	}
	return false
}

func subnet(v6 bool, old netip.Prefix, rs []route, managed bool) (netip.Prefix, error) {
	if old.IsValid() {
		if overlap(old, rs, managed) {
			return netip.Prefix{}, fmt.Errorf("saved AmneziaWG subnet %s conflicts with a host route", old)
		}
		return old, nil
	}
	for range 256 {
		var b [16]byte
		rand.Read(b[:8])
		b[0] = 0xfd
		p := netip.PrefixFrom(netip.AddrFrom16(b), 64)
		if !v6 {
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, b[1], b[2], 0}), 24)
		}
		if !overlap(p, rs, managed) {
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("no unused private subnet for AmneziaWG")
}

func freeUDP(port int) bool {
	addr := &net.UDPAddr{Port: port}
	s, err := net.ListenUDP("udp", addr)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

func choosePort(old, requested int, reserved string, managed bool) (uint16, error) {
	excluded := make(map[int]bool)
	for _, s := range strings.Fields(reserved) {
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			return 0, errors.New("invalid reserved port")
		}
		excluded[p] = true
	}
	if requested == 0 {
		requested = old
	}
	if requested != 0 {
		if requested < 1024 || requested > 65535 || excluded[requested] || (!(managed && old == requested) && !freeUDP(requested)) {
			return 0, errors.New("AWG_PORT must be an available UDP port from 1024 to 65535")
		}
		return uint16(requested), nil
	}
	for range 64 {
		p, err := rand.Int(rand.Reader, big.NewInt(10000-1024))
		if err != nil {
			return 0, err
		}
		port := int(p.Int64()) + 1024
		if !excluded[port] && freeUDP(port) {
			return uint16(port), nil
		}
	}
	return 0, errors.New("no free UDP port found; specify AWG_PORT")
}

func ipv6Forwarding(dev string) bool {
	if !validUplink(dev) {
		return false
	}
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return true
	}
	_, err = os.Stat("/proc/sys/net/ipv6/conf/" + dev + "/force_forwarding")
	return err == nil
}

func (n *network) discover(port, mtu int, reserved string, managed bool) error {
	if _, err := net.InterfaceByName(tunnelName); err == nil && !managed {
		return errors.New(tunnelName + " is already in use")
	}
	if fi, err := os.Stat("/dev/net/tun"); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return errors.New("AmneziaWG requires /dev/net/tun")
	}
	dev, pathMTU, err := uplink("1.1.1.1")
	if err != nil {
		return err
	}
	n.Uplink = dev
	n.Uplink6 = ""
	if v6, m, err := uplink("2606:4700:4700::1111"); err == nil && ipv6Forwarding(v6) && m >= minMTU+128 {
		n.Uplink6 = v6
		pathMTU = min(pathMTU, m)
	}
	if mtu < 0 {
		mtu = 0
		if n.FixedMTU {
			mtu = n.MTU
		}
	}
	n.FixedMTU = mtu != 0
	if n.MTU, err = chooseMTU(pathMTU, mtu); err != nil {
		return err
	}
	if n.Port, err = choosePort(int(n.Port), port, reserved, managed); err != nil {
		return err
	}
	for _, family := range []string{"-4", "-6"} {
		rs, err := routes(family, "route", "show", "table", "all")
		if err != nil {
			return fmt.Errorf("cannot check %s routing table: %w", family, err)
		}
		if family == "-4" {
			n.IPv4, err = subnet(false, n.IPv4, rs, managed)
		} else {
			n.IPv6, err = subnet(true, n.IPv6, rs, managed)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
