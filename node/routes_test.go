package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go4.org/netipx"
)

func TestNetworkPlan(t *testing.T) {
	for _, v := range []struct{ uplink, requested, want int }{{1500, 0, 1372}, {9000, 0, 1380}, {1410, 0, 1282}, {1500, 1300, 1300}, {1500, 1410, 0}, {1280, 0, 0}, {1500, 1200, 0}} {
		got, err := chooseMTU(v.uplink, v.requested)
		if got != v.want || (err != nil) != (v.want == 0) {
			t.Fatalf("MTU %+v got %d %v", v, got, err)
		}
	}
	for _, p := range []int{-1, 23, 65536, 8443, 443} {
		if _, err := choosePort(0, p, "443 8443", false); err == nil {
			t.Fatalf("unsafe port %d", p)
		}
	}
	p, err := choosePort(5643, 0, "443 8443", true)
	if err != nil || p != 5643 {
		t.Fatal("port changed on re-run")
	}
	routes := []route{{Dev: "eth0", Dst: "default"}, {Dev: "bridge", Dst: "10.1.0.0/16"}, {Dev: "docker", Dst: "10.2.3.8"}, {Dev: "vtawg0", Dst: "10.8.7.0/24"}}
	for _, v := range []struct {
		cidr          string
		managed, want bool
	}{
		{"10.1.2.0/24", false, true}, {"10.2.3.0/24", false, true}, {"10.8.7.0/24", true, false},
		{"10.8.7.0/24", false, true}, {"10.9.9.0/24", false, false},
	} {
		if got := overlap(netip.MustParsePrefix(v.cidr), routes, v.managed); got != v.want {
			t.Errorf("overlap %+v", v)
		}
	}
}

// Deterministic, artificial allocation data. No production policy or network
// requests are needed to verify the complement and resource bounds.
func sampleAllocation() allocation {
	a := allocation{Status: "ok", Endpoint: "country-resource-list"}
	a.Data.QueryTime = "2026-12-28T00:00:00"
	for i := range 8192 {
		s := fmt.Sprintf("%d.%d.%d.0/20", 40+i/2048, (i/8)%256, (i%8)*32)
		a.Data.Resources.IPv4 = append(a.Data.Resources.IPv4, netip.MustParsePrefix(s))
	}
	for i := range 2048 {
		s := fmt.Sprintf("2a00:%x::/32", i*2)
		a.Data.Resources.IPv6 = append(a.Data.Resources.IPv6, netip.MustParsePrefix(s))
	}
	return a
}

func TestRoutingPolicy(t *testing.T) {
	a := sampleAllocation()
	b, _ := json.Marshal(a)
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	policy, err := parseAllocation(bytes.NewReader(b), now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "routes.json")
	if err := writeJSON(path, policy); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedRoutes(path, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedRoutes(path, now.AddDate(0, 0, 46)); err == nil {
		t.Fatal("expired cache accepted")
	}
	tampered := policy
	tampered.Domains = []string{"com"}
	if err := writeJSON(path, tampered); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cachedRoutes(path, now); err == nil {
		t.Fatal("modified cache accepted")
	}
	allowed, err := policy.allowedIPs("198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	var through netipx.IPSetBuilder
	for _, s := range strings.Split(allowed, ", ") {
		through.AddPrefix(netip.MustParsePrefix(s))
	}
	set, err := through.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		ip   string
		want bool
	}{
		{"198.51.100.7", false}, {"198.51.100.6", true}, {"198.51.100.8", true},
		{"1.1.1.1", true}, {"8.8.8.8", true}, {"40.0.0.1", false}, {"40.0.15.255", false}, {"40.0.16.0", true},
		{"2a00::1", false}, {"2a00:1::1", true}, {"::1", true}, {"2606:4700:4700::1111", true},
	} {
		if got := set.Contains(netip.MustParseAddr(v.ip)); got != v.want {
			t.Errorf("wrong route for %s", v.ip)
		}
	}
	if policy.Date != "2026-12-28" || len(policy.Domains) == 0 {
		t.Fatal("policy metadata missing")
	}
	if _, err := parseAllocation(bytes.NewReader(b), now.AddDate(0, 0, 20)); err == nil {
		t.Fatal("stale policy accepted")
	}
	if _, err := parseAllocation(bytes.NewReader(b), now.AddDate(0, 0, -10)); err == nil {
		t.Fatal("future policy accepted")
	}
	for _, bad := range []string{"0.0.0.0/0", "1.1.1.1/32", "10.0.0.0/24", "2001:db8::/32", "192.0.2.7/23", "100.64.0.0/11", "169.254.0.0/16"} {
		a.Data.Resources.IPv4[0] = netip.MustParsePrefix(bad)
		b, _ = json.Marshal(a)
		if _, err := parseAllocation(bytes.NewReader(b), now); err == nil {
			t.Fatalf("invalid direct prefix accepted %s", bad)
		}
	}
	for _, bad := range []string{"", "{}", strings.Repeat("x", 3<<20)} {
		if _, err := parseAllocation(strings.NewReader(bad), now); err == nil {
			t.Fatal("invalid feed accepted")
		}
	}
}

func TestRouteRefresh(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "routes.json")
	data, err := json.Marshal(sampleAllocation())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch r.URL.Path {
		case "/slow":
			if n == 2 {
				w.Write(data)
				return
			}
		case "/truncated":
			w.Header().Set("Content-Length", "200")
			w.Write([]byte("{"))
			return
		case "/invalid":
			w.Write([]byte("{}"))
			return
		case "/later":
			w.Header().Set("Retry-After", "90")
		case "/redirect":
			http.Redirect(w, r, "/slow", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	check := func(endpoint string, days, want int, ok bool) {
		t.Helper()
		calls.Store(0)
		err := refresh(path, server.URL+endpoint, now.AddDate(0, 0, days), 0)
		if (err == nil) != ok || calls.Load() != int32(want) {
			t.Fatalf("%s after %d days: %d requests, error %v", endpoint, days, calls.Load(), err)
		}
	}
	check("/truncated", 0, 2, false)
	check("/invalid", 0, 1, false)
	check("/redirect", 0, 1, false)
	check("/later", 0, 1, false)
	check("/unavailable", 0, 2, false)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("untrusted response was cached")
	}
	check("/slow", 0, 2, true)
	check("/unavailable", 0, 0, true)
	check("/unavailable", 7, 1, true)
	check("/unavailable", 46, 2, false)
	check("/slow", 46, 2, false)
	if _, _, err := cachedRoutes(path, now); err != nil {
		t.Fatal("failed refresh damaged the previous snapshot")
	}
}
