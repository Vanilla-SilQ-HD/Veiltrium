package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubscriptionHTTPS(t *testing.T) {
	dir := t.TempDir()
	token := strings.Repeat("a1", 32)
	digest := sha256.Sum256([]byte(token))
	name := filepath.Join(dir, hex.EncodeToString(digest[:]))
	path := "/s/" + token
	const authority = "feeds.example.org:9443"
	const body = `{"private":"synthetic"}`
	write := func(s feedSnapshot) {
		t.Helper()
		data, err := json.Marshal(s)
		if err != nil || os.WriteFile(name, data, 0640) != nil {
			t.Fatal("snapshot creation")
		}
	}
	write(feedSnapshot{Format: "singbox", Body: body})
	expired := feedHandler(dir, authority, time.Now().Add(-time.Second))
	handler := feedHandler(dir, authority, time.Now().Add(time.Hour))
	tlsReq := httptest.NewRequest(http.MethodGet, "https://"+authority+path, nil)
	tlsReq.RequestURI = path
	live := httptest.NewRecorder()
	handler.ServeHTTP(live, tlsReq)
	stale := httptest.NewRecorder()
	expired.ServeHTTP(stale, tlsReq)
	if live.Code != http.StatusOK || live.Body.String() != body ||
		stale.Code != http.StatusNotFound || strings.Contains(stale.Body.String(), body) {
		t.Fatal("did not stop profile delivery at certificate expiry")
	}
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()
	get := func(method, url, host string, status int, want string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || string(data) != want {
			t.Fatalf("unexpected %s response: %d, %d bytes", method, resp.StatusCode, len(data))
		}
		if resp.Header.Get("Cache-Control") != "private, no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("secret response can be cached or referred")
		}
		if status == http.StatusOK {
			ct := "application/json"
			if want != body {
				ct = "text/plain; charset=utf-8"
			}
			if resp.Header.Get("Content-Type") != ct || resp.Header.Get("Profile-Update-Interval") != "1" {
				t.Fatal("profile headers")
			}
		} else if resp.Header.Get("Profile-Title") != "" {
			t.Fatal("unexpected subscription metadata")
		}
	}
	get("GET", path, authority, 200, body)
	for _, bad := range []string{"/", "/api/clients", "/s/", "/s/../" + token, path + "/", path + "?", path + "?token=x", path + "1",
		"/s/" + strings.ToUpper(token), "/s/" + strings.Repeat("b2", 32), "/s/%61" + token[1:], "/s/" + hex.EncodeToString(digest[:])} {
		get("GET", bad, authority, 404, "Not found\n")
	}
	get("GET", path, "admin.example.org:9443", 404, "Not found\n")
	get("POST", path, authority, 404, "Not found\n")
	get("HEAD", path, authority, 404, "")
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Host = authority
	handler.ServeHTTP(w, req)
	if w.Code != 404 {
		t.Fatal("plain HTTP accepted")
	}

	write(feedSnapshot{Format: "singbox", Body: "old", Date: "2002-01-01", Fallback: body})
	get("GET", path, authority, 200, body)
	for _, kind := range []string{"happ", "hiddify", "hiddify-awg"} {
		write(feedSnapshot{Format: kind, Body: kind})
		get("GET", path, authority, 200, kind)
	}
	for _, s := range []feedSnapshot{
		{Format: "invalid", Body: body}, {Format: "singbox", Body: body, Date: "bad"},
		{Format: "singbox", Body: strings.Repeat("x", maxSnapshot)}, {Format: "singbox"},
	} {
		write(s)
		get("GET", path, authority, 404, "Not found\n")
	}
	write(feedSnapshot{Format: "singbox", Body: body})
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	get("GET", path, authority, 404, "Not found\n")
}

func TestSubscriptionExpiry(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		age  int
		want string
	}{{-2, "full"}, {0, "split"}, {45, "split"}, {46, "full"}} {
		s := feedSnapshot{Body: "split", Fallback: "full", Date: now.AddDate(0, 0, -tc.age).Format(time.DateOnly)}
		if got := s.content(now); got != tc.want {
			t.Errorf("age %d got %s", tc.age, got)
		}
	}
}
