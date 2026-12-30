package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const csrfHeader = "X-Veiltrium"

type Server struct {
	helper   *Helper
	authFile string
	static   fs.FS

	hosts map[string]bool // host names besides localhost: the server's address (the panel through the VPN)
	now   func() time.Time

	mu          sync.Mutex
	sessions    map[string]*session
	failCount   int       // failed logins in a row, for the rate limit
	lastFail    time.Time // the latest of them
	lockedUntil time.Time // no password check before this
	busy        bool      // a client change is running

	// one helper call at a time: each one runs the installer, which takes a lock on the
	// server; concurrent page loads (status + clients) would otherwise collide on it
	callMu sync.Mutex
	// one password check at a time: the failure count is read and updated as a whole
	loginMu sync.Mutex
}

func NewServer(helper *Helper, authFile string, static fs.FS) *Server {
	return &Server{helper: helper, authFile: authFile, static: static, sessions: map[string]*session{},
		hosts: map[string]bool{}, now: time.Now}
}

// AllowHost lets the browser name the server by this IP address (the panel reached through the
// VPN: http://IP:PORT/). Only an address: a host name could be pointed elsewhere (DNS rebinding).
func (s *Server) AllowHost(addr string) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return errors.New("--host must be an IP address, got " + strconv.Quote(addr))
	}
	s.hosts[ip.String()] = true
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/session", s.authed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/status", s.authed(s.simple("status")))
	mux.HandleFunc("GET /api/standby", s.authed(s.simple("standby-status")))
	mux.HandleFunc("POST /api/standby/verify", s.authed(s.verifyStandby))
	mux.HandleFunc("GET /api/clients", s.authed(s.simple("list-clients")))
	mux.HandleFunc("POST /api/russia-check", s.authed(s.simple("check-russia")))
	mux.HandleFunc("GET /api/clients/{name}", s.authed(s.showClient))
	mux.HandleFunc("GET /api/clients/{name}/subscription", s.authed(s.subscription))
	mux.HandleFunc("POST /api/clients/{name}/subscription", s.authed(s.subscription))
	mux.HandleFunc("DELETE /api/clients/{name}/subscription", s.authed(s.subscription))
	mux.HandleFunc("POST /api/clients", s.authed(s.addClient))
	mux.HandleFunc("DELETE /api/clients/{name}", s.authed(s.removeClient))
	mux.HandleFunc("POST /api/clients/{name}/reset", s.authed(s.resetClient))
	mux.HandleFunc("POST /api/clients/{name}/limits", s.authed(s.setLimits))
	mux.HandleFunc("POST /api/clients/{name}/disable", s.authed(s.disableClient))
	mux.HandleFunc("POST /api/clients/{name}/enable", s.authed(s.enableClient))
	mux.HandleFunc("GET /api/audit", s.authed(s.simple("audit")))
	mux.Handle("GET /", s.staticHandler())
	return s.guard(mux)
}

// guard: local host names and the server's own address only (a DNS-rebinding page cannot talk to the panel), the same
// origin and a custom header on every API change (no cross-site requests), strict headers.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !localHost(r.Host) && !s.hosts[hostIP(r.Host)] {
			http.Error(w, "use the SSH tunnel (http://localhost:<port>/) or the panel's VPN profile", http.StatusMisdirectedRequest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				if r.Header.Get(csrfHeader) != "1" || !sameOrigin(r) {
					writeError(w, http.StatusForbidden, "cross-site request refused")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func localHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// hostIP: the address in a Host header in canonical form, or "" if it is not an IP address.
func hostIP(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

// sameOrigin: an Origin header (browsers send it on POST and DELETE) must name this host.
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	u, err := url.Parse(o)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host == r.Host
}

// ---- static files (the built web interface) -------------------------------------

func (s *Server) staticHandler() http.Handler {
	files := http.FileServerFS(s.static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// an unknown API path is an error, not the web app's page
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(s.static, p); err != nil {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" // the app has one page
			files.ServeHTTP(w, r2)
			return
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// Each request must be exactly one bounded JSON value. LimitReader alone
// accepts a valid prefix followed by an arbitrarily large second document.
func decodeRequest(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}
