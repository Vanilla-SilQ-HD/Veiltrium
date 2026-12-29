package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func testState(t *testing.T) state {
	t.Helper()
	s := state{Enabled: true}
	s.Network = network{Port: 5123, MTU: 1350, Uplink: "eth0", IPv4: netip.MustParsePrefix("10.13.4.0/24"), IPv6: netip.MustParsePrefix("fd23:45::/64")}
	if err := s.reconcile(map[string]bool{"main": true, "zed": true, "alice": false}, false, ""); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReconcile(t *testing.T) {
	s := testState(t)
	main, alice, zed := s.Clients["main"], s.Clients["alice"], s.Clients["zed"]
	before, err := s.config()
	if err != nil || len(before.Peers) != 2 || main.Slot != 2 || zed.Slot != 4 {
		t.Fatal("bad initial roster")
	}
	if _, ok := before.Peers["alice"]; ok {
		t.Fatal("disabled peer in server config")
	}
	data, _ := json.Marshal(before)
	for _, c := range s.Clients {
		secret, _ := json.Marshal(c.Private)
		if bytes.Contains(data, secret) {
			t.Fatal("client private key in server configuration")
		}
	}
	active := map[string]bool{"main": true, "zed": false, "alice": true, "bob": true}
	if err := s.reconcile(active, false, ""); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(zed.Private, s.Clients["zed"].Private) || !bytes.Equal(alice.PSK, s.Clients["alice"].PSK) || s.Clients["bob"].Slot != 5 {
		t.Fatal("enable/disable changed credentials or reused a slot")
	}
	delete(active, "alice")
	if err := s.reconcile(active, false, "zed"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Clients["alice"]; ok || s.Clients["zed"].Slot != zed.Slot || bytes.Equal(zed.Private, s.Clients["zed"].Private) ||
		bytes.Equal(zed.PSK, s.Clients["zed"].PSK) || !reflect.DeepEqual(main, s.Clients["main"]) {
		t.Fatal("incorrect reset or removal")
	}
	if err := s.reconcile(active, true, ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(s.Private, before.Private) || bytes.Equal(s.Header, before.Header) || bytes.Equal(main.Private, s.Clients["main"].Private) {
		t.Fatal("rotation left old keys")
	}
}

func TestPlanAndImport(t *testing.T) {
	d := t.TempDir()
	s := testState(t)
	path := filepath.Join(d, "amneziawg.json")
	if err := writeJSON(path, s); err != nil {
		t.Fatal(err)
	}
	r := strings.NewReader("alice disabled\nzed active\n")
	if err := plan([]string{"--out", d, "--state", path}, r); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("insecure state file")
	}
	got, err := load(path)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatal("non-idempotent plan")
	}
	var cfg server
	if err := readJSON(filepath.Join(d, "server.json"), &cfg); err != nil || cfg.validate() != nil {
		t.Fatal("server config missing")
	}
	if err := verifyRoster(path, strings.NewReader("alice disabled\nzed active\n")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "alice disabled\n", "alex disabled\nzed active\n", "alice active\nzed active\n"} {
		if verifyRoster(path, strings.NewReader(bad)) == nil {
			t.Fatal("inconsistent backup accepted")
		}
	}
	if err := run([]string{"same-node", path, path}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(d, "other")
	if err := writeJSON(other, testState(t)); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"same-node", path, other}); err == nil {
		t.Fatal("different identity accepted")
	}
	for _, s := range []string{"{}", "{", "null", `{"unknown":"value"}`, `{}{}`} {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := load(path); err == nil {
			t.Fatal("bad state accepted")
		}
	}
}

func TestStateValidation(t *testing.T) {
	for _, bad := range []func(*state){
		func(s *state) { s.Version++ }, func(s *state) { s.Header = make([]byte, 32) }, func(s *state) { s.Network.Port = 22 },
		func(s *state) { s.Network.IPv4 = netip.MustParsePrefix("0.0.0.0/0") }, func(s *state) { s.Network.Uplink = "a\" drop" },
		func(s *state) { s.Network.Uplink6 = ".." }, func(s *state) { s.Network.IPv6 = netip.MustParsePrefix("2001::/64") },
		func(s *state) { s.Network.MTU = 9999 }, func(s *state) { s.Clients["eve"] = s.Clients["alice"] },
		func(s *state) { p := s.Clients["main"]; p.Disabled = true; s.Clients["main"] = p },
		func(s *state) { p := s.Clients["zed"]; p.Private = s.Clients["main"].Private; s.Clients["zed"] = p },
	} {
		s := testState(t)
		bad(&s)
		if _, err := s.config(); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	for _, bad := range []string{"../test active", "main active", "alice 1", "alice active\nalice disabled", "alice active\n\n", "no space extra"} {
		if _, err := roster(strings.NewReader(bad)); err == nil {
			t.Fatal("invalid client list")
		}
	}
}

func TestProfile(t *testing.T) {
	s := testState(t)
	var b strings.Builder
	for _, bad := range []string{"alice", "nonexistent"} {
		if s.profile(&b, bad, "198.51.100.1", "::/0") == nil || b.Len() > 0 {
			t.Fatal("inactive profile issued")
		}
	}
	if s.profile(&b, "main", "1.1.1.1\nPostUp = foo", "::/0") == nil {
		t.Fatal("bad endpoint accepted")
	}
	if err := s.profile(&b, "main", "198.51.100.1", "0.0.0.0/0, ::/0"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.13.4.2/32, fd23:45::2/128", "Endpoint = 198.51.100.1:5123", "MTU = 1350", "RandomTrailers = on", "HeaderProtectionKey = ", "ContentPaddingAddition = 0-32"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
	cfg, _ := s.config()
	if strings.Count(cfg.uapi(), "public_key=") != 2 || strings.Contains(cfg.uapi(), "disable_cookies=true") {
		t.Fatal("bad UAPI config")
	}
}

func TestStats(t *testing.T) {
	cfg, _ := testState(t).config()
	raw := fmt.Sprintf("listen_port=%d\nprivate_key=%x\n", cfg.Network.Port, cfg.Private)
	for _, p := range cfg.Peers {
		raw += fmt.Sprintf("public_key=%x\npreshared_key=%x\nendpoint=192.0.2.1:42\nrx_bytes=35\ntx_bytes=86\nlast_handshake_time_sec=44\n", p.Public, p.PSK)
	}
	v, err := cfg.stats(raw, "abc")
	if err != nil || v.Clients["main"].Up != 35 || v.Clients["main"].Down != 86 {
		t.Fatal("bad counters")
	}
	data, _ := json.Marshal(v)
	for _, value := range []string{"192.0.2", hex.EncodeToString(cfg.Private), "key", "endpoint"} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("sensitive stats output")
		}
	}
	for _, bad := range []string{"", strings.Replace(raw, "rx_bytes=35", "rx_bytes=-7", 1), raw + "public_key=unknown\n", strings.Replace(raw, "5123", "5124", 1)} {
		if _, err := cfg.stats(bad, "abc"); err == nil {
			t.Fatal("bad peer snapshot accepted")
		}
	}
}
