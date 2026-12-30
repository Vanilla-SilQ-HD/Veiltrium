package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"go4.org/netipx"
)

const ripeURL = "https://stat.ripe.net/data/country-resource-list/data.json?resource=ru&v4_format=prefix"

type allocation struct {
	Status   string `json:"status"`
	Endpoint string `json:"data_call_name"`
	Data     struct {
		QueryTime string `json:"query_time"`
		Resources struct {
			IPv4 []netip.Prefix `json:"ipv4"`
			IPv6 []netip.Prefix `json:"ipv6"`
		} `json:"resources"`
	} `json:"data"`
}

type routing struct {
	Date    string         `json:"date"`
	Direct  []netip.Prefix `json:"direct"`
	Domains []string       `json:"domains"`
}

var errRoutes = errors.New("invalid or stale RU allocation list")

func parseAllocation(r io.Reader, now time.Time) (routing, error) {
	var a allocation
	const limit = 2 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return routing{}, err
	}
	if len(b) > limit || json.Unmarshal(b, &a) != nil || a.Status != "ok" || a.Endpoint != "country-resource-list" {
		return routing{}, errRoutes
	}
	stamp, err := time.Parse("2006-01-02T15:04:05", a.Data.QueryTime)
	if err != nil || stamp.After(now.Add(24*time.Hour)) || now.Sub(stamp) > 14*24*time.Hour {
		return routing{}, errRoutes
	}
	v4, v6 := a.Data.Resources.IPv4, a.Data.Resources.IPv6
	if len(v4) < 5000 || len(v4) > 30000 || len(v6) < 500 || len(v6) > 10000 {
		return routing{}, errRoutes
	}
	var bld netipx.IPSetBuilder
	for i, networks := range [][]netip.Prefix{v4, v6} {
		for _, p := range networks {
			ip := p.Addr()
			if !p.IsValid() || p != p.Masked() || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
				(i == 0 && (!ip.Is4() || p.Bits() < 12)) ||
				(i == 1 && (!ip.Is6() || ip.As16()[0]>>5 != 1 || p.Bits() < 25)) {
				return routing{}, errRoutes
			}
			bld.AddPrefix(p)
		}
	}
	set, err := bld.IPSet()
	if err != nil {
		return routing{}, errRoutes
	}
	return buildRoutes(set, stamp)
}

func buildRoutes(set *netipx.IPSet, stamp time.Time) (routing, error) {
	direct := set.Prefixes()
	// Guard both aggregate address space and prefix counts against truncated
	// responses and accidental changes to the country or response format.
	var size4, size6 uint64
	var count4, count6 int
	for _, p := range direct {
		if p.Addr().Is4() {
			size4 += 1 << uint(32-p.Bits())
			count4++
		} else {
			if p.Bits() <= 48 {
				size6 += 1 << uint(48-p.Bits())
			}
			count6++
		}
	}
	if size4 < 25000000 || size4 > 75000000 || size6 < 100_000_000 || size6 > 1_200_000_000 ||
		count4 < 3000 || count6 < 500 {
		return routing{}, errRoutes
	}
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3", "2001:db8::/32",
		"1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32"} {
		if set.OverlapsPrefix(netip.MustParsePrefix(s)) {
			return routing{}, errRoutes
		}
	}
	return routing{Date: stamp.Format(time.DateOnly), Direct: direct,
		Domains: []string{"ru", "xn--p1ai", "xn--80adxhks"}}, nil
}

func routeDate(date string, now time.Time) (time.Time, bool) {
	stamp, err := time.Parse(time.DateOnly, date)
	return stamp, err == nil && !stamp.After(now.Add(24*time.Hour)) && now.Sub(stamp) <= 45*24*time.Hour
}

// Validate the cached data as well as the response. A broken or edited
// snapshot must never silently open a wider route around the tunnel.
func cachedRoutes(path string, now time.Time) (routing, time.Time, error) {
	var r routing
	if readJSON(path, &r) != nil || len(r.Direct) > 40000 {
		return routing{}, time.Time{}, errRoutes
	}
	stamp, current := routeDate(r.Date, now)
	if !current {
		return routing{}, time.Time{}, errRoutes
	}
	var b netipx.IPSetBuilder
	for _, p := range r.Direct {
		ip := p.Addr()
		if !p.IsValid() || p != p.Masked() || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
			(ip.Is4() && p.Bits() < 7) || (ip.Is6() && (ip.As16()[0]>>5 != 1 || p.Bits() < 18)) {
			return routing{}, time.Time{}, errRoutes
		}
		b.AddPrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return routing{}, time.Time{}, errRoutes
	}
	want, err := buildRoutes(set, stamp)
	if err != nil || !slices.Equal(want.Domains, r.Domains) || !slices.Equal(want.Direct, r.Direct) {
		return routing{}, time.Time{}, errRoutes
	}
	return r, stamp, nil
}

// Split configurations contain more specific routes, so awg-quick will not
// install the usual /0 policy rule. Keep the actual endpoint on the uplink.
func (r routing) allowedIPs(endpoint string) (string, error) {
	ip, err := netip.ParseAddr(endpoint)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return "", errors.New("invalid tunnel endpoint")
	}
	var through netipx.IPSetBuilder
	through.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	through.AddPrefix(netip.MustParsePrefix("::/0"))
	for _, p := range r.Direct {
		through.RemovePrefix(p)
	}
	through.Remove(ip)
	via, err := through.IPSet()
	if err != nil {
		return "", err
	}
	var allowed strings.Builder
	for _, p := range via.Prefixes() {
		if allowed.Len() != 0 {
			allowed.WriteString(", ")
		}
		allowed.WriteString(p.String())
		if allowed.Len() > 1200000 {
			return "", errRoutes
		}
	}
	return allowed.String(), nil
}

// Never follow a redirect or relax validation after a slow response.
func fetchRoutes(url string, now time.Time, timeout time.Duration) (routing, error) {
	client := http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Get(url)
	if err != nil {
		return routing{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		if res.StatusCode < 500 || res.Header.Get("Retry-After") != "" {
			return routing{}, fmt.Errorf("%w: RIPEstat HTTP status %d", errRoutes, res.StatusCode)
		}
		return routing{}, fmt.Errorf("RIPEstat HTTP status %d", res.StatusCode)
	}
	return parseAllocation(res.Body, now)
}

// The installer starts this while it configures the services. A working
// snapshot never waits for a retry. Only a cold or expired cache needs the
// longer request, as RIPEstat may take nearly a minute to build a response.
func refresh(path, url string, now time.Time, retryDelay time.Duration) error {
	old, stamp, cachedErr := cachedRoutes(path, now)
	if cachedErr == nil && now.Sub(stamp) < 7*24*time.Hour {
		return nil
	}
	next, err := fetchRoutes(url, now, 12*time.Second)
	if cachedErr != nil && err != nil && !errors.Is(err, errRoutes) {
		fmt.Fprintln(os.Stderr, "RU routes: no usable snapshot, retrying RIPEstat once.")
		time.Sleep(retryDelay)
		next, err = fetchRoutes(url, now, time.Minute)
	}
	if err != nil {
		if cachedErr != nil {
			return fmt.Errorf("cannot refresh RU routes: %w", err)
		}
		fmt.Fprintf(os.Stderr, "RU routes: keeping the last verified list from %s (%v)\n", old.Date, err)
		return nil
	}
	if cachedErr == nil && next.Date <= old.Date {
		return nil
	}
	return writeJSON(path, next)
}
