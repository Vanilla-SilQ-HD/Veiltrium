package main

// The public process has no access to the panel, helper socket, token registry
// or VPN state. Only the installer can publish or replace a single snapshot.
import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const feedDir = "/var/lib/veiltrium-feeds"
const maxSnapshot = 3 << 20

var feedPath = regexp.MustCompile(`^/s/[a-f0-9]{64}$`)

type feedSnapshot struct {
	Format   string `json:"format"`
	Body     string `json:"body"`
	Date     string `json:"date,omitempty"`
	Fallback string `json:"fallback,omitempty"`
}

func (s feedSnapshot) content(now time.Time) string {
	if s.Date == "" {
		return s.Body
	}
	if _, ok := routeDate(s.Date, now); !ok {
		return s.Fallback
	}
	return s.Body
}

func feedHandler(dir, authority string, expires time.Time) http.Handler {
	// Bound simultaneous reads of large route lists on small VPS instances.
	slots := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "private, no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		fail := func() { http.Error(w, "Not found", http.StatusNotFound) }
		// Even an existing connection must stop receiving profiles at expiry.
		now := time.Now()
		if !now.Before(expires) || r.Method != http.MethodGet || r.TLS == nil || !strings.EqualFold(r.Host, authority) ||
			!feedPath.MatchString(r.RequestURI) || r.ContentLength != 0 {
			fail()
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			fail()
			return
		}
		digest := sha256.Sum256([]byte(strings.TrimPrefix(r.RequestURI, "/s/")))
		path := filepath.Join(dir, hex.EncodeToString(digest[:]))
		// The parent is root-owned. Open once so a concurrent atomic rotation
		// cannot mix the metadata and the payload of two different grants.
		file, err := os.Open(path)
		if err != nil {
			fail()
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxSnapshot {
			fail()
			return
		}
		var s feedSnapshot
		data, err := io.ReadAll(io.LimitReader(file, maxSnapshot+1))
		if err != nil || len(data) > maxSnapshot || json.Unmarshal(data, &s) != nil {
			fail()
			return
		}
		body := s.content(now)
		if body == "" {
			fail()
			return
		}
		switch s.Format {
		case "singbox":
			h.Set("Content-Type", "application/json")
		case "happ", "hiddify", "hiddify-awg":
			h.Set("Content-Type", "text/plain; charset=utf-8")
		default:
			fail()
			return
		}
		h.Set("Profile-Update-Interval", "1")
		h.Set("Profile-Title", "Veiltrium")
		_, _ = io.WriteString(w, body)
	})
}

func feedCertificate(host, cert, key string) (tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return pair, errors.New("cannot load subscription certificate and key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return pair, err
	}
	pair.Leaf = leaf
	chain := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		ca, err := x509.ParseCertificate(raw)
		if err != nil {
			return pair, err
		}
		chain.AddCert(ca)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: chain}); err != nil {
		return pair, errors.New("subscription certificate is expired, untrusted or does not match the hostname")
	}
	return pair, nil
}

func serveFeeds(host, port string) error {
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(creds) {
		return errors.New("missing subscription credentials")
	}
	pair, err := feedCertificate(host, filepath.Join(creds, "cert"), filepath.Join(creds, "key"))
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(host, port)
	srv := http.Server{
		Addr: ":" + port, Handler: feedHandler(feedDir, addr, pair.Leaf.NotAfter),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
	}
	network := "tcp"
	if net.ParseIP(host).To4() != nil {
		network = "tcp4"
	}
	listener, err := net.Listen(network, srv.Addr)
	if err != nil {
		return err
	}
	return srv.ServeTLS(listener, "", "")
}
