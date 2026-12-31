package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestSubscriptionIP(t *testing.T) {
	for _, bad := range []string{
		"", "https://1.2.3.4", "example.org", "1.2.3.4:9443", "01.2.3.4", "::ffff:1.2.3.4", "::1",
		"0.0.0.1", "10.1.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.31.0.1",
		"192.0.0.1", "192.0.2.1", "192.168.1.1", "192.88.99.1", "198.18.1.1", "198.51.100.1",
		"203.0.113.1", "224.1.2.3", "240.1.2.3", "255.255.255.255",
	} {
		if publicFeedIP(bad) {
			t.Errorf("accepted %q for a public IP certificate", bad)
		}
	}
	if !publicFeedIP("1.2.3.4") {
		t.Error("public IPv4 refused")
	}
}

func TestHTTP01Scope(t *testing.T) {
	const host = "192.0.2.1"
	const path = "/.well-known/acme-challenge/synthetic"
	h := http01Handler(host, path, "proof")
	for _, tc := range []struct {
		method, host, target, body string
		want                       int
	}{
		{"GET", host, path, "", 200},
		{"GET", host + ":80", path, "", 200},
		{"GET", "192.0.2.2", path, "", 404},
		{"GET", host + ":9443", path, "", 404},
		{"GET", host, path + "?q", "", 404},
		{"GET", host, path + "/", "", 404},
		{"GET", host, "/", "", 404},
		{"GET", host, "/s/" + strings.Repeat("a", 64), "", 404},
		{"GET", host, "/api/session", "", 404},
		{"POST", host, path, "", 404},
		{"HEAD", host, path, "", 404},
		{"GET", host, path, "extra", 404},
	} {
		req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		req.Host = tc.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want || (w.Body.String() == "proof") != (tc.want == 200) {
			t.Errorf("%s %s%s: %d", tc.method, tc.host, tc.target, w.Code)
		}
	}
}

func TestACMEAccountKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.pem")
	key, err := feedAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := feedAccountKey(path)
	if err != nil || !key.Equal(saved) {
		t.Fatal("account key changed on restart")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("account file permissions")
	}
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := feedAccountKey(path); err == nil {
		t.Fatal("silently replaced a damaged account")
	}
}

// Use a cached authorization so this test runs offline, without root or a
// privileged port. Exercise the real ACME client, including a finalize reply
// without Location. A syntactically valid but untrusted result must never
// replace the old pair or leave a temporary private key behind.
func TestIPOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.pem")
	const old = "keep this pair"
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const host = "192.0.2.1"
	var orderOK, csrOK, downloaded atomic.Bool
	var cert atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.Header().Set("Content-Type", "application/json")
		getPayload := func(v any) {
			var msg struct{ Payload string }
			if json.NewDecoder(r.Body).Decode(&msg) != nil {
				t.Error("missing ACME message")
				return
			}
			data, err := base64.RawURLEncoding.DecodeString(msg.Payload)
			if err != nil || json.Unmarshal(data, v) != nil {
				t.Error("invalid order payload")
			}
		}
		switch r.URL.Path {
		case "/dir":
			fmt.Fprintf(w, `{"newNonce":"%[1]s/nonce","newAccount":"%[1]s/account","newOrder":"%[1]s/new","meta":{"profiles":{"shortlived":"test"}}}`, base)
		case "/nonce":
			w.WriteHeader(204)
		case "/account":
			w.Header().Set("Location", base+"/acct/1")
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/new":
			var order struct {
				Profile     string
				Identifiers []acme.AuthzID
			}
			getPayload(&order)
			orderOK.Store(order.Profile == "shortlived" && len(order.Identifiers) == 1 && order.Identifiers[0] == acme.IPIDs(host)[0])
			w.Header().Set("Location", base+"/order")
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"status":"pending","authorizations":["%s/auth"]}`, base)
		case "/auth":
			fmt.Fprintf(w, `{"status":"valid","identifier":{"type":"ip","value":"%s"}}`, host)
		case "/order":
			if cert.Load() == nil {
				fmt.Fprintf(w, `{"status":"ready","finalize":"%s/finalize"}`, base)
			} else {
				fmt.Fprintf(w, `{"status":"valid","certificate":"%s/cert"}`, base)
			}
		case "/finalize":
			var req struct{ CSR string }
			getPayload(&req)
			der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil || csr.CheckSignature() != nil {
				t.Error("invalid CSR")
				w.WriteHeader(400)
				return
			}
			csrOK.Store(len(csr.IPAddresses) == 1 && csr.IPAddresses[0].Equal(net.ParseIP(host)) &&
				len(csr.DNSNames) == 0 && !account.PublicKey.Equal(csr.PublicKey))
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: csr.IPAddresses,
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(159 * time.Hour)}
			raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, issuer)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			cert.Store(raw)
			fmt.Fprint(w, `{"status":"processing"}`)
		case "/cert":
			downloaded.Store(true)
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Load().([]byte)})
		default:
			t.Error("unexpected request", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := &acme.Client{Key: account, DirectoryURL: srv.URL + "/dir", HTTPClient: srv.Client()}
	err = issueIPCertificate(ctx, client, host, path)
	if err == nil || !strings.Contains(err.Error(), "untrusted") || !orderOK.Load() || !csrOK.Load() || !downloaded.Load() {
		t.Fatalf("order, IP CSR, retrieval or trust check failed: %v", err)
	}
	data, err := os.ReadFile(path)
	files, _ := os.ReadDir(dir)
	if err != nil || !bytes.Equal(data, []byte(old)) || len(files) != 1 {
		t.Fatal("failed order replaced credentials or left a staged key behind")
	}
}
