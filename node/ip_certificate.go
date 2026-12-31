package main

// Automatic subscriptions use a single IPv4 SAN. Only the installer and its
// six-hour timer (both under the node lock) can create an order or change keys.
import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
)

const feedACMEDir = "/etc/veiltrium/feeds-acme"
const renewBefore = 88 * time.Hour // 72 hours into a 160-hour certificate

func publicFeedIP(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, reserved := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	} {
		if netip.MustParsePrefix(reserved).Contains(addr) {
			return false
		}
	}
	return true
}

// A single rename publishes the chain and matching key together. A failed
// issuance, an untrusted chain or a wrong SAN leaves the working pair intact.
func saveFeedPEM(path string, key *ecdsa.PrivateKey, chain [][]byte, host string) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	for _, raw := range chain {
		if err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: raw}); err != nil {
			f.Close()
			return err
		}
	}
	if err = pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if host != "" {
		pair, err := feedCertificate(host, f.Name(), f.Name())
		if err != nil {
			return err
		}
		if len(pair.Leaf.IPAddresses) != 1 || len(pair.Leaf.DNSNames) != 0 ||
			time.Until(pair.Leaf.NotAfter) <= renewBefore {
			return errors.New("unexpected subscription certificate identifiers or validity")
		}
	}
	return os.Rename(f.Name(), path)
}

func feedAccountKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return key, saveFeedPEM(path, key, nil, "")
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("invalid subscription ACME account key")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func renewIPCertificate(host string) error {
	if !publicFeedIP(host) {
		return errors.New("automatic subscriptions require a public IPv4 address")
	}
	path := filepath.Join(feedACMEDir, "tls.pem")
	if pair, err := feedCertificate(host, path, path); err == nil && time.Until(pair.Leaf.NotAfter) > renewBefore {
		return nil
	}
	account, err := feedAccountKey(filepath.Join(feedACMEDir, "account.pem"))
	if err != nil {
		return err
	}
	client := &acme.Client{Key: account, DirectoryURL: acme.LetsEncryptURL, UserAgent: "Veiltrium"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return issueIPCertificate(ctx, client, host, path)
}

func issueIPCertificate(ctx context.Context, client *acme.Client, host, path string) error {
	// SUB_DOMAIN=auto or an explicit yes at initial setup accepts the
	// subscriber agreement. Look up the existing account on later runs.
	account, err := client.GetReg(ctx, "")
	switch {
	case errors.Is(err, acme.ErrNoAccount):
		if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return fmt.Errorf("ACME registration: %w", err)
		}
	case err != nil:
		return fmt.Errorf("ACME account: %w", err)
	default:
		client.KID = acme.KeyID(account.URI)
	}
	order, err := client.AuthorizeOrder(ctx, acme.IPIDs(host), acme.WithOrderIssuanceProfile("shortlived"))
	if err != nil {
		return fmt.Errorf("ACME IP order: %w", err)
	}
	for _, url := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return err
		}
		if auth.Identifier.Type != "ip" || auth.Identifier.Value != host {
			return errors.New("unexpected ACME identifier")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		if err := authorizeHTTP01(ctx, client, host, url, auth.Challenges); err != nil {
			return err
		}
	}
	ready, err := client.WaitOrder(ctx, order.URI)
	if err != nil {
		return fmt.Errorf("ACME IP validation: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		IPAddresses: []net.IP{net.ParseIP(host).To4()},
	}, key)
	if err != nil {
		return err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, ready, csr, true)
	if err != nil {
		return fmt.Errorf("ACME certificate issuance: %w", err)
	}
	return saveFeedPEM(path, key, chain, host)
}
