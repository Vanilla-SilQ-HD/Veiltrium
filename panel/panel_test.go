package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$600000$") {
		t.Fatalf("format: %s", h)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Fatal("the right password is rejected")
	}
	for _, bad := range []string{"correct horse batter", "", "correct horse battery "} {
		if VerifyPassword(h, bad) {
			t.Fatalf("a wrong password is accepted: %q", bad)
		}
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("a short password is accepted")
	}
	for _, bad := range []string{"", "pbkdf2-sha256$1$AAAA$AAAA", "md5$600000$x$y", strings.Replace(h, "600000", "1000", 1)} {
		if VerifyPassword(bad, "correct horse battery") {
			t.Fatalf("a malformed hash is accepted: %q", bad)
		}
	}
}

func TestValidRequest(t *testing.T) {
	ok := [][2]string{{"status", ""}, {"list-clients", ""}, {"check-russia", ""}, {"show-client", "main"}, {"show-client", "anna"},
		{"subscribe", "main singbox"}, {"subscribe", "alice happ"}, {"subscription", "alice"}, {"unsubscribe", "main"},
		{"add-client", "a_b-1"}, {"remove-client", "x"}, {"reset-client", "bob"}, {"audit", ""},
		{"disable-client", "bob"}, {"enable-client", "bob"},
		{"set-client", "bob limit=53687091200 expires=2026-12-31 reset=monthly"}, {"set-client", "a_b-1 limit=none expires=none reset=none"},
		{"set-client", "bob limit=1 expires=2028-02-29 reset=daily"}, {"set-client", "bob limit=1000000000000000 expires=none reset=weekly"}}
	for _, c := range ok {
		if err := ValidRequest(c[0], c[1]); err != nil {
			t.Errorf("%v rejected: %v", c, err)
		}
	}
	bad := [][2]string{{"reboot", ""}, {"status", "x"}, {"show-client", ""}, {"show-client", "../x"},
		{"subscribe", "../x singbox"}, {"subscribe", "bob hy2"}, {"subscribe", "bob happ\nstatus"}, {"unsubscribe", "--help"},
		{"add-client", "Anna"}, {"add-client", "main"}, {"remove-client", "main"}, {"reset-client", "main"}, {"reset-client", "Bob"}, {"reset-client", "a;id"}, {"reset-client", ""}, {"audit", "5"}, {"add-client", "a b"},
		{"add-client", "a;id"}, {"add-client", strings.Repeat("a", 33)}, {"show-client", "anna\nstatus"}, {"check-russia", "x"},
		{"disable-client", "main"}, {"enable-client", "main"}, {"disable-client", ""}, {"disable-client", "Bob"}, {"enable-client", "a b"},
		{"set-client", ""}, {"set-client", "bob"}, {"set-client", "main limit=1 expires=none reset=none"},
		{"set-client", "bob limit=1 expires=none reset=none\nadd-client x"}, {"set-client", "bob limit=1 expires=none reset=none "},
		{"set-client", "bob  limit=1 expires=none reset=none"}, {"set-client", "bob limit=-5 expires=none reset=none"},
		{"set-client", "bob limit=0 expires=none reset=none"}, {"set-client", "bob limit=9999999999999999 expires=none reset=weekly"},
		{"set-client", "bob limit=12345678901234567 expires=none reset=none"}, {"set-client", "bob limit= expires=none reset=none"},
		{"set-client", "bob limit=1.5 expires=none reset=none"}, {"set-client", "bob limit=0x10 expires=none reset=none"},
		{"set-client", "bob limit=1 expires=2027-02-30 reset=none"}, {"set-client", "bob limit=1 expires=2026-13-01 reset=none"},
		{"set-client", "bob limit=1 expires=31-12-2026 reset=none"}, {"set-client", "bob limit=1 expires=none reset=hourly"},
		{"set-client", "bob expires=none limit=1 reset=none"}, {"set-client", "bob limit=1 expires=none"},
		{"set-client", "Bob limit=1 expires=none reset=none"}, {"set-client", "bob;id limit=1 expires=none reset=none"}}
	for _, c := range bad {
		if err := ValidRequest(c[0], c[1]); err == nil {
			t.Errorf("%q accepted", c)
		}
	}
}

func TestLocalHost(t *testing.T) {
	for _, h := range []string{"localhost:8080", "127.0.0.1:2096", "[::1]:9", "LOCALHOST:1", "localhost"} {
		if !localHost(h) {
			t.Errorf("%s refused", h)
		}
	}
	for _, h := range []string{"evil.example:8080", "127.0.0.2:80", "localhost.evil.example", "192.0.2.1:2096", ""} {
		if localHost(h) {
			t.Errorf("%s accepted", h)
		}
	}
}

// fakeHelper answers like the real one: it records the request and plays a script.
func fakeHelper(t *testing.T, reply func(req string) string) (string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var reqs []string
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				line, _ := bufio.NewReader(c).ReadString('\n')
				req := strings.TrimSpace(line)
				mu.Lock()
				reqs = append(reqs, req)
				mu.Unlock()
				_, _ = io.WriteString(c, reply(req))
				c.Close()
			}()
		}
	}()
	return sock, &reqs
}

// TestCallsAreSerial: page loads fire status and clients at once; the helper runs the
// installer, which takes a lock, so the panel must send one request at a time.
func TestCallsAreSerial(t *testing.T) {
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	sock, _ := fakeHelper(t, func(req string) string {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return "::json {\"ok\":true}\n::exit 0\n"
	})
	ts, c := newTestServer(t, sock)
	ck, _ := login(t, ts, c, "correct horse battery")
	cookie := map[string]string{"Cookie": sessionCookie + "=" + ck.Value}
	var wg sync.WaitGroup
	for _, p := range []string{"/api/status", "/api/clients", "/api/clients/main"} {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			r := do(t, c, "GET", ts.URL+p, "", cookie)
			r.Body.Close()
			if r.StatusCode != 200 {
				t.Errorf("%s: %d", p, r.StatusCode)
			}
		}(p)
	}
	wg.Wait()
	if maxInFlight != 1 {
		t.Fatalf("%d helper calls ran at once", maxInFlight)
	}
}

func newTestServer(t *testing.T, sock string) (*httptest.Server, *http.Client) {
	t.Helper()
	auth := filepath.Join(t.TempDir(), "auth")
	h, _ := HashPassword("correct horse battery")
	if err := os.WriteFile(auth, []byte(h+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	static := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Veiltrium</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")}}
	ts := httptest.NewServer(NewServer(&Helper{Socket: sock}, auth, static).Handler())
	t.Cleanup(ts.Close)
	return ts, ts.Client()
}

func do(t *testing.T, c *http.Client, method, url, body string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func login(t *testing.T, ts *httptest.Server, c *http.Client, pw string) (*http.Cookie, int) {
	t.Helper()
	resp := do(t, c, "POST", ts.URL+"/api/login", `{"password":"`+pw+`"}`, map[string]string{csrfHeader: "1", "Origin": ts.URL})
	defer resp.Body.Close()
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie {
			return ck, resp.StatusCode
		}
	}
	return nil, resp.StatusCode
}

func TestAPI(t *testing.T) {
	sock, reqs := fakeHelper(t, func(req string) string {
		switch {
		case req == "status":
			return "::log hello\n::json {\"schema\":\"veiltrium-status/1\"}\n::exit 0\n"
		case strings.HasPrefix(req, "add-client"):
			return "::step write\n::step restart\n::log ok\n::json {\"ok\":true}\n::exit 0\n"
		case req == "audit":
			return "::json [{\"time\":\"2026-10-20T10:00:00Z\",\"source\":\"cli\",\"action\":\"install\",\"target\":\"-\",\"result\":\"ok\"}]\n::exit 0\n"
		case strings.HasPrefix(req, "set-client bob ") || req == "disable-client bob" || req == "enable-client bob":
			return "::step write\n::json {\"ok\":true}\n::exit 0\n"
		case req == "subscribe bob singbox", req == "subscription bob", req == "unsubscribe bob":
			return "::json {\"ok\":true}\n::exit 0\n"
		case req == "reset-client bob":
			return "::step write\n::json {\"ok\":true}\n::exit 0\n"
		case strings.HasPrefix(req, "remove-client"):
			return "::step write\n::log ✖ ERROR: the change did not pass the checks\n::json null\n::exit 1\n"
		}
		return "::exit 1\n"
	})
	ts, c := newTestServer(t, sock)
	u := ts.URL

	// nothing without a session
	if r := do(t, c, "GET", u+"/api/status", "", nil); r.StatusCode != 401 {
		t.Fatalf("status without a session: %d", r.StatusCode)
	}
	// login needs the header and the same origin
	r := do(t, c, "POST", u+"/api/login", `{"password":"correct horse battery"}`, map[string]string{"Origin": u})
	if r.StatusCode != 403 {
		t.Fatalf("login without the CSRF header: %d", r.StatusCode)
	}
	r = do(t, c, "POST", u+"/api/login", `{"password":"correct horse battery"}`,
		map[string]string{csrfHeader: "1", "Origin": "http://evil.example"})
	if r.StatusCode != 403 {
		t.Fatalf("login from another origin: %d", r.StatusCode)
	}
	if ck, code := login(t, ts, c, "wrong password!"); ck != nil || code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	ck, code := login(t, ts, c, "correct horse battery")
	if ck == nil || code != 200 || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login: %d %+v", code, ck)
	}
	cookie := map[string]string{"Cookie": sessionCookie + "=" + ck.Value}

	r = do(t, c, "GET", u+"/api/status", "", cookie)
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(b), "veiltrium-status/1") {
		t.Fatalf("status: %d %s", r.StatusCode, b)
	}
	if r.Header.Get("Cache-Control") != "no-store" || !strings.Contains(r.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("API headers missing")
	}
	// a name the helper would refuse never reaches it
	before := len(*reqs)
	r = do(t, c, "GET", u+"/api/clients/..%2Fx", "", cookie)
	if r.StatusCode != 400 || len(*reqs) != before {
		t.Fatalf("bad client name: %d", r.StatusCode)
	}
	// a change without the header is refused even with a session
	h := map[string]string{"Cookie": cookie["Cookie"], "Origin": u}
	if r := do(t, c, "POST", u+"/api/clients", `{"name":"anna"}`, h); r.StatusCode != 403 {
		t.Fatalf("add without the CSRF header: %d", r.StatusCode)
	}
	h[csrfHeader] = "1"
	feed := u + "/api/clients/bob/subscription"
	for _, tc := range []struct {
		method, body string
		want         int
		auth         map[string]string
	}{
		{"GET", "", 401, nil},
		{"POST", `{"format":"singbox"}`, 403, cookie},
		{"DELETE", "", 403, cookie},
		{"POST", `{"format":"hy2"}`, 400, h},
		{"POST", `{"format":"singbox\nstatus"}`, 400, h},
		{"POST", `{"format":"singbox"}`, 200, h},
		{"GET", "", 200, cookie},
		{"DELETE", "", 200, h},
	} {
		got := do(t, c, tc.method, feed, tc.body, tc.auth)
		got.Body.Close()
		if got.StatusCode != tc.want || !strings.Contains(got.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("subscription %s: got %d, want %d", tc.method, got.StatusCode, tc.want)
		}
	}
	r = do(t, c, "POST", u+"/api/clients", `{"name":"anna"}`, h)
	b, _ = io.ReadAll(r.Body)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 || lines[0] != `{"step":"write"}` || !strings.Contains(lines[2], `"result":{"ok":true}`) {
		t.Fatalf("add stream: %q", lines)
	}
	if (*reqs)[len(*reqs)-1] != "add-client anna" {
		t.Fatalf("helper request: %q", (*reqs)[len(*reqs)-1])
	}
	r = do(t, c, "DELETE", u+"/api/clients/anna", "", h)
	b, _ = io.ReadAll(r.Body)
	var last map[string]string
	ls := strings.Split(strings.TrimSpace(string(b)), "\n")
	_ = json.Unmarshal([]byte(ls[len(ls)-1]), &last)
	if last["error"] != "the change did not pass the checks" {
		t.Fatalf("remove error: %q", b)
	}
	if r := do(t, c, "DELETE", u+"/api/clients/main", "", h); r.StatusCode != 400 {
		t.Fatalf("removing main: %d", r.StatusCode)
	}
	if r := do(t, c, "POST", u+"/api/clients/bob/reset", "", map[string]string{"Cookie": cookie["Cookie"], "Origin": u}); r.StatusCode != 403 {
		t.Fatalf("reset without the CSRF header: %d", r.StatusCode)
	}
	if r := do(t, c, "POST", u+"/api/clients/bob/reset", "", map[string]string{csrfHeader: "1", "Origin": u}); r.StatusCode != 401 {
		t.Fatalf("reset without a session: %d", r.StatusCode)
	}
	r = do(t, c, "POST", u+"/api/clients/bob/reset", "", h)
	b, _ = io.ReadAll(r.Body)
	if ls := strings.Split(strings.TrimSpace(string(b)), "\n"); len(ls) != 2 || ls[0] != `{"step":"write"}` || (*reqs)[len(*reqs)-1] != "reset-client bob" {
		t.Fatalf("reset stream: %q", b)
	}
	if r := do(t, c, "POST", u+"/api/clients/main/reset", "", h); r.StatusCode != 400 {
		t.Fatalf("resetting main: %d", r.StatusCode)
	}
	// limits, disable and enable: the same guard, streamed like the other changes
	lim := `{"limit":53687091200,"expires":"2026-12-31","reset":"monthly"}`
	for _, p := range []string{"limits", "disable", "enable"} {
		if r := do(t, c, "POST", u+"/api/clients/bob/"+p, lim, map[string]string{"Cookie": cookie["Cookie"], "Origin": u}); r.StatusCode != 403 {
			t.Fatalf("%s without the CSRF header: %d", p, r.StatusCode)
		}
		if r := do(t, c, "POST", u+"/api/clients/bob/"+p, lim, map[string]string{csrfHeader: "1", "Origin": u}); r.StatusCode != 401 {
			t.Fatalf("%s without a session: %d", p, r.StatusCode)
		}
		if r := do(t, c, "POST", u+"/api/clients/main/"+p, lim, h); r.StatusCode != 400 {
			t.Fatalf("%s for main: %d", p, r.StatusCode)
		}
	}
	for _, c2 := range [][2]string{
		{"limits", lim}, {"disable", ""}, {"enable", ""},
		{"limits", `{"limit":null,"expires":null,"reset":"none"}`},
	} {
		r = do(t, c, "POST", u+"/api/clients/bob/"+c2[0], c2[1], h)
		b, _ = io.ReadAll(r.Body)
		if ls := strings.Split(strings.TrimSpace(string(b)), "\n"); len(ls) != 2 || ls[0] != `{"step":"write"}` {
			t.Fatalf("%s stream: %q", c2[0], b)
		}
	}
	want := []string{"set-client bob limit=53687091200 expires=2026-12-31 reset=monthly", "disable-client bob", "enable-client bob",
		"set-client bob limit=none expires=none reset=none"}
	if got := (*reqs)[len(*reqs)-4:]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("helper requests: %q", got)
	}
	before = len(*reqs)
	for _, body := range []string{
		`{"limit":-5,"expires":null,"reset":"none"}`, `{"limit":1.5,"expires":null,"reset":"none"}`, `{"limit":12345678901234567,"expires":null,"reset":"none"}`,
		`{"limit":1e3,"expires":null,"reset":"none"}`, `{"limit":"1 expires=none","expires":null,"reset":"none"}`,
		`{"limit":1,"expires":"2027-02-30","reset":"none"}`, `{"limit":1,"expires":"2026-12-31\nadd-client x","reset":"none"}`,
		`{"limit":1,"expires":null,"reset":"hourly"}`, `{"limit":1,"expires":null,"reset":null}`,
		`{"expires":null,"reset":"none"}`, `{"limit":1,"reset":"none"}`, `{"limit":1,"expires":null}`, `[]`, `{`, ``,
	} {
		if r := do(t, c, "POST", u+"/api/clients/bob/limits", body, h); r.StatusCode != 400 {
			t.Fatalf("limits body %q: %d", body, r.StatusCode)
		}
	}
	if r := do(t, c, "POST", u+"/api/clients/bob%20limit=1/limits", lim, h); r.StatusCode != 400 {
		t.Fatalf("limits with a bad name: %d", r.StatusCode)
	}
	if len(*reqs) != before {
		t.Fatalf("a refused limits request reached the helper: %q", (*reqs)[before:])
	}
	r = do(t, c, "GET", u+"/api/audit", "", cookie)
	b, _ = io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(b), `"action":"install"`) {
		t.Fatalf("audit: %d %s", r.StatusCode, b)
	}
	if r := do(t, c, "GET", u+"/api/audit", "", nil); r.StatusCode != 401 {
		t.Fatalf("audit without a session: %d", r.StatusCode)
	}
	// logout ends the session
	do(t, c, "POST", u+"/api/logout", "", h)
	if r := do(t, c, "GET", u+"/api/status", "", cookie); r.StatusCode != 401 {
		t.Fatalf("status after logout: %d", r.StatusCode)
	}
}

func TestHostAndRateLimit(t *testing.T) {
	sock, _ := fakeHelper(t, func(string) string { return "::exit 0\n" })
	ts, c := newTestServer(t, sock)
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Host = "rebind.evil.example"
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("foreign Host: %d", r.StatusCode)
	}
	r = do(t, c, "GET", ts.URL+"/clients", "", nil) // the app's own routes fall back to index.html
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(b), "<title>Veiltrium</title>") {
		t.Fatalf("index fallback: %d", r.StatusCode)
	}
	for i := 0; i < 5; i++ {
		login(t, ts, c, "wrong password!")
	}
	if ck, code := login(t, ts, c, "correct horse battery"); ck != nil || code != 429 {
		t.Fatalf("after 5 failures the right password must wait: %d", code)
	}
}

// TestServerHost: the server's own address (the panel through the VPN) is accepted only when given,
// and only as an IP address.
func TestServerHost(t *testing.T) {
	s := NewServer(&Helper{}, "", fstest.MapFS{})
	for _, bad := range []string{"", "panel.example", "203.0.113.7:2096", "localhost"} {
		if s.AllowHost(bad) == nil {
			t.Errorf("AllowHost(%q) accepted", bad)
		}
	}
	h := s.Handler()
	get := func(host string) int {
		req := httptest.NewRequest("GET", "/api/session", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := get("203.0.113.7:2096"); code != http.StatusMisdirectedRequest {
		t.Fatalf("server address before AllowHost: %d", code)
	}
	if err := s.AllowHost("203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"203.0.113.7:2096", "203.0.113.7"} {
		if code := get(host); code != http.StatusUnauthorized {
			t.Errorf("%s: %d (want 401: allowed, not signed in)", host, code)
		}
	}
	for _, host := range []string{"203.0.113.8:2096", "203.0.113.7.nip.io:2096", "evil.example"} {
		if code := get(host); code != http.StatusMisdirectedRequest {
			t.Errorf("%s: %d", host, code)
		}
	}
}

// TestLoginBackoff: after 5 failures every further one pauses logins for 1, 2, 4 ... 60 min;
// the pause stays at an hour; a success or a day without failures starts the count again.
func TestLoginBackoff(t *testing.T) {
	sock, _ := fakeHelper(t, func(string) string { return "::exit 0\n" })
	auth := filepath.Join(t.TempDir(), "auth")
	hash, _ := HashPassword("correct horse battery")
	if err := os.WriteFile(auth, []byte(hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(&Helper{Socket: sock}, auth, fstest.MapFS{})
	clock := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	h := s.Handler()
	try := func(pw string) (int, string) {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"password":"`+pw+`"}`))
		req.Host = "127.0.0.1:2096"
		req.Header.Set(csrfHeader, "1")
		req.Header.Set("Origin", "http://127.0.0.1:2096")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Header().Get("Retry-After")
	}
	for i := 0; i < 4; i++ {
		if code, _ := try("wrong password!"); code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, code)
		}
	}
	if code, _ := try("wrong password!"); code != http.StatusUnauthorized { // the 5th: checked, then the pause
		t.Fatalf("failure 5: %d", code)
	}
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		code, ra := try("correct horse battery")
		if code != http.StatusTooManyRequests || ra != strconv.Itoa(int(want/time.Second)) {
			t.Fatalf("paused for %v: %d, Retry-After %q", want, code, ra)
		}
		clock = clock.Add(want)
		if code, _ := try("wrong password!"); code != http.StatusUnauthorized {
			t.Fatalf("after the pause of %v: %d", want, code)
		}
	}
	for i := 0; i < 10; i++ { // the pause stops growing at an hour and stays there
		clock = clock.Add(time.Hour + time.Second)
		if code, _ := try("wrong password!"); code != http.StatusUnauthorized {
			t.Fatalf("failure after the pause %d: %d", i, code)
		}
	}
	if _, ra := try("correct horse battery"); ra != "3600" {
		t.Fatalf("the longest pause: Retry-After %q", ra)
	}
	clock = clock.Add(time.Hour + time.Second)
	if code, _ := try("correct horse battery"); code != http.StatusOK {
		t.Fatalf("right password after the pause: %d", code)
	}
	for i := 0; i < 4; i++ { // a success started the count again
		try("wrong password!")
	}
	if code, _ := try("correct horse battery"); code != http.StatusOK {
		t.Fatalf("4 failures after a success must not pause: %d", code)
	}
	for i := 0; i < 5; i++ {
		try("wrong password!")
	}
	clock = clock.Add(25 * time.Hour) // a day without failures: the pause is over and the count forgotten
	for i := 0; i < 4; i++ {
		if code, _ := try("wrong password!"); code != http.StatusUnauthorized {
			t.Fatalf("a day later, failure %d: %d", i+1, code)
		}
	}
	if code, _ := try("correct horse battery"); code != http.StatusOK {
		t.Fatalf("a day later the count starts again: %d", code)
	}
}

func TestHelperTimeout(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			time.Sleep(2 * time.Second) // never answers in time
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (&Helper{Socket: sock}).Call(ctx, "status", "", nil); err == nil {
		t.Fatal("no error after the timeout")
	}
	if time.Since(start) > time.Second {
		t.Fatal("the timeout was not honoured")
	}
}

// TestBusyAndUnknownAPI: helper exit 75 is "the installer lock is busy" (503, and the same
// text in the change stream); an unregistered /api/ path is a JSON 404, not the web page.
func TestBusyAndUnknownAPI(t *testing.T) {
	sock, _ := fakeHelper(t, func(req string) string {
		if strings.HasPrefix(req, "add-client") {
			return "::exit 75\n"
		}
		if req == "status" {
			return "::log ERROR: another run holds the lock\n::exit 75\n"
		}
		return "::exit 1\n"
	})
	ts, c := newTestServer(t, sock)
	u := ts.URL
	ck, _ := login(t, ts, c, "correct horse battery")
	h := map[string]string{"Cookie": sessionCookie + "=" + ck.Value, "Origin": u, csrfHeader: "1"}

	r := do(t, c, "GET", u+"/api/status", "", h)
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 503 || !strings.Contains(string(b), "another run holds the lock") {
		t.Fatalf("busy status: %d %s", r.StatusCode, b)
	}
	r = do(t, c, "GET", u+"/api/clients", "", h)
	b, _ = io.ReadAll(r.Body)
	if r.StatusCode != 409 {
		t.Fatalf("other failure: %d %s", r.StatusCode, b)
	}
	r = do(t, c, "POST", u+"/api/clients", `{"name":"anna"}`, h)
	b, _ = io.ReadAll(r.Body)
	if !strings.Contains(string(b), `"error":"the server is busy`) {
		t.Fatalf("busy change: %s", b)
	}
	r = do(t, c, "GET", u+"/api/nope", "", h)
	b, _ = io.ReadAll(r.Body)
	if r.StatusCode != 404 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(b), `"error"`) {
		t.Fatalf("unknown API path: %d %s", r.StatusCode, b)
	}
	if r := do(t, c, "GET", u+"/some/page", "", nil); r.StatusCode != 200 {
		t.Fatalf("SPA fallback: %d", r.StatusCode)
	}
}
