package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

// These are the official 3.1 options. The UAPI and awg-quick spellings are
// kept together so server and client cannot drift. Keep cookie protection on.
var parameters = []struct{ api, conf, value string }{
	{"jc", "Jc", "3"}, {"jmin", "Jmin", "40"}, {"jmax", "Jmax", "600"},
	{"s1", "S1", "16"}, {"s2", "S2", "16"}, {"s3", "S3", "16"}, {"s4", "S4", "16"},
	{"h1", "H1", "1"}, {"h2", "H2", "2"}, {"h3", "H3", "3"}, {"h4", "H4", "4"},
	{"content_padding_addition", "ContentPaddingAddition", "0-32"},
}

func (cfg server) uapi() string {
	var b strings.Builder
	n := cfg.Network
	fmt.Fprintf(&b, "private_key=%x\nlisten_port=%d\n", cfg.Private, n.Port)
	for _, v := range parameters {
		fmt.Fprintf(&b, "%s=%s\n", v.api, v.value)
	}
	fmt.Fprintf(&b, "header_protection_key=%x\nrandom_trailers=true\n", cfg.Header)
	var names []string
	for name := range cfg.Peers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := cfg.Peers[name]
		fmt.Fprintf(&b, "public_key=%x\npreshared_key=%x\nallowed_ip=%s/32\nallowed_ip=%s/128\n",
			p.Public, p.PSK, address(n.IPv4, p.Slot), address(n.IPv6, p.Slot))
	}
	return b.String()
}

func (s state) profile(w io.Writer, name, host, allowed string) error {
	c, ok := s.Clients[name]
	if !s.Enabled || !ok || c.Disabled {
		return errors.New("AmneziaWG is unavailable for this client")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return errors.New("expected an IPv4 server address")
	}
	if allowed == "" {
		return errors.New("empty AmneziaWG route list")
	}
	key, err := public(s.Private)
	if err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString
	n := s.Network
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32, %s/128\nDNS = 1.1.1.1, 1.0.0.1\nMTU = %d\n",
		b64(c.Private), address(n.IPv4, c.Slot), address(n.IPv6, c.Slot), n.MTU)
	for _, v := range parameters {
		fmt.Fprintf(&b, "%s = %s\n", v.conf, v.value)
	}
	fmt.Fprintf(&b, "HeaderProtectionKey = %s\nRandomTrailers = on\n\n", b64(s.Header))
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s:%d\nPersistentKeepalive = 25\nAllowedIPs = %s\n",
		b64(key), b64(c.PSK), ip, n.Port, allowed)
	_, err = io.WriteString(w, b.String())
	return err
}
