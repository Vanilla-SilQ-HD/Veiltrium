package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

const linkState = "/run/veiltrium-awg-link.json"
const linkAlias = "veiltrium-amneziawg"

// Only setup / teardown run as root. The long-lived protocol process attaches
// to the preconfigured, user-owned TUN without CAP_NET_ADMIN.
type linkChanges struct {
	Index int    `json:"index"`
	IPv4  string `json:"ipv4,omitempty"`
	IPv6  string `json:"ipv6,omitempty"`
}

func ip(args ...string) error {
	c := exec.Command("ip", args...)
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("configuring %s: %w", tunnelName, err)
	}
	return nil
}

func forwardingPath(name string, ipv6 bool) string {
	if ipv6 {
		return "/proc/sys/net/ipv6/conf/" + name + "/force_forwarding"
	}
	return "/proc/sys/net/ipv4/conf/" + name + "/forwarding"
}

func (l *linkChanges) enable(dev string, ipv6 bool) error {
	if !validUplink(dev) {
		return errState
	}
	if ipv6 {
		b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err == nil && strings.TrimSpace(string(b)) == "1" {
			return nil
		}
	}
	path := forwardingPath(dev, ipv6)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(b)) == "0" {
		if ipv6 {
			l.IPv6 = dev
		} else {
			l.IPv4 = dev
		}
		if err := writeJSON(linkState, l); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
			return err
		}
	}
	return os.WriteFile(forwardingPath(tunnelName, ipv6), []byte("1\n"), 0600)
}

func setup(path, user string) (err error) {
	var cfg server
	if err := readJSON(path, &cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if !clientName.MatchString(user) {
		return errors.New("invalid tunnel owner")
	}
	if err := teardown(); err != nil {
		return err
	}
	if _, err := net.InterfaceByName(tunnelName); err == nil {
		return errors.New(tunnelName + " is already in use")
	}
	if err := ip("tuntap", "add", "dev", tunnelName, "mode", "tun", "user", user, "vnet_hdr"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = ip("link", "del", "dev", tunnelName)
			_ = teardown()
		}
	}()
	n := cfg.Network
	if err := ip("link", "set", "dev", tunnelName, "alias", linkAlias, "mtu", strconv.Itoa(n.MTU)); err != nil {
		return err
	}
	nic, err := net.InterfaceByName(tunnelName)
	if err != nil {
		return err
	}
	l := linkChanges{Index: nic.Index}
	if err := writeJSON(linkState, l); err != nil {
		return err
	}
	if err := ip("address", "add", address(n.IPv4, 1).String()+"/24", "dev", tunnelName); err != nil {
		return err
	}
	if err := l.enable(n.Uplink, false); err != nil {
		return err
	}
	if n.Uplink6 != "" {
		if err := ip("-6", "address", "add", address(n.IPv6, 1).String()+"/64", "dev", tunnelName, "nodad"); err != nil {
			return err
		}
		if err := l.enable(n.Uplink6, true); err != nil {
			return err
		}
	}
	return ip("link", "set", "dev", tunnelName, "up")
}

func teardown() error {
	var l linkChanges
	if err := readJSON(linkState, &l); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if nic, err := net.InterfaceByName(tunnelName); err == nil && nic.Index == l.Index {
		b, err := os.ReadFile("/sys/class/net/" + tunnelName + "/ifalias")
		if err != nil || strings.TrimSpace(string(b)) != linkAlias {
			return errors.New("unexpected owner of " + tunnelName)
		}
		if err := ip("link", "del", "dev", tunnelName); err != nil {
			return err
		}
	}
	for i, dev := range []string{l.IPv4, l.IPv6} {
		if dev == "" {
			continue
		}
		if !validUplink(dev) {
			return errState
		}
		if _, err := net.InterfaceByName(dev); err != nil {
			continue
		}
		if err := os.WriteFile(forwardingPath(dev, i == 1), []byte("0\n"), 0600); err != nil {
			return err
		}
	}
	return os.Remove(linkState)
}

func attach(mtu int) (tun.Device, error) {
	nic, err := net.InterfaceByName(tunnelName)
	if err != nil || nic.MTU != mtu || nic.Flags&net.FlagUp == 0 {
		return nil, errors.New("tunnel is unavailable or has an unexpected MTU")
	}
	ifr, err := unix.NewIfreq(tunnelName)
	if err != nil {
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, err
	}
	t, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	return t, err
}
