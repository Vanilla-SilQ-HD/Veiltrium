// The root-owned state includes client secrets. Only the server configuration
// (active peers, public keys and pre-shared keys) reaches the network service.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	stateVersion = 1
	maxSlot      = 254
	tunnelName   = "vtawg0"
)

var (
	clientName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	deviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	errState   = errors.New("invalid AmneziaWG state; restore a known-good backup")
)

type network struct {
	Port     uint16       `json:"port"`
	MTU      int          `json:"mtu"`
	FixedMTU bool         `json:"fixed_mtu"`
	IPv4     netip.Prefix `json:"ipv4"`
	IPv6     netip.Prefix `json:"ipv6"`
	Uplink   string       `json:"uplink"`
	Uplink6  string       `json:"uplink6,omitempty"`
}

type identity struct {
	Version int     `json:"version"`
	Network network `json:"network"`
	Private []byte  `json:"private"`
	Header  []byte  `json:"header"`
}

type client struct {
	Slot     int    `json:"slot"`
	Private  []byte `json:"private"`
	PSK      []byte `json:"psk"`
	Disabled bool   `json:"disabled,omitempty"`
}

type state struct {
	identity
	Enabled bool              `json:"enabled"`
	Clients map[string]client `json:"clients"`
}

type peer struct {
	Slot   int    `json:"slot"`
	Public []byte `json:"public"`
	PSK    []byte `json:"psk"`
}

type server struct {
	identity
	Peers map[string]peer `json:"peers"`
}

// Never include source text or values in diagnostics about private files.
func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 2<<20 {
		return errState
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return errState
	}
	return nil
}

func writeJSON(path string, v any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func randomKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func newPrivate() ([]byte, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key.Bytes(), nil
}

func public(key []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, errState
	}
	return k.PublicKey().Bytes(), nil
}

func validKey(key []byte) bool {
	return len(key) == 32 && !bytes.Equal(key, make([]byte, 32))
}

func (cfg server) validate() error {
	if cfg.Version != stateVersion || !cfg.Network.valid() || !validKey(cfg.Private) || !validKey(cfg.Header) ||
		cfg.Peers["main"].Slot != 2 || len(cfg.Peers) > maxSlot-1 {
		return errState
	}
	pub, err := public(cfg.Private)
	if err != nil {
		return err
	}
	keys := map[string]bool{string(pub): true, string(cfg.Header): true, string(cfg.Private): true}
	used := map[int]bool{}
	for name, p := range cfg.Peers {
		if !clientName.MatchString(name) || p.Slot < 2 || p.Slot > maxSlot || used[p.Slot] {
			return errState
		}
		used[p.Slot] = true
		for _, k := range [][]byte{p.Public, p.PSK} {
			if !validKey(k) || keys[string(k)] {
				return errState
			}
			keys[string(k)] = true
		}
	}
	return nil
}

func (s state) config() (server, error) {
	cfg := server{identity: s.identity, Peers: make(map[string]peer)}
	if s.Clients["main"].Disabled {
		return server{}, errState
	}
	for name, c := range s.Clients {
		if !validKey(c.Private) {
			return server{}, errState
		}
		pub, err := public(c.Private)
		if err != nil {
			return server{}, err
		}
		cfg.Peers[name] = peer{Slot: c.Slot, Public: pub, PSK: c.PSK}
	}
	// A disabled peer must still own its original address and keys.
	if err := cfg.validate(); err != nil {
		return server{}, err
	}
	for name, c := range s.Clients {
		if c.Disabled {
			delete(cfg.Peers, name)
		}
	}
	return cfg, nil
}

func load(path string) (state, error) {
	var s state
	if err := readJSON(path, &s); err != nil {
		return state{}, err
	}
	_, err := s.config()
	return s, err
}

func roster(r io.Reader) (map[string]bool, error) {
	active := map[string]bool{"main": true}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		name, mode, ok := strings.Cut(scanner.Text(), " ")
		_, exists := active[name]
		if !ok || !clientName.MatchString(name) || exists || (mode != "active" && mode != "disabled") {
			return nil, errors.New("invalid client list")
		}
		active[name] = mode == "active"
		if len(active) > maxSlot-1 {
			return nil, fmt.Errorf("AmneziaWG supports at most %d added clients on this subnet", maxSlot-2)
		}
	}
	return active, scanner.Err()
}

// Encrypted backups must agree with the registry. Never replace a missing
// identity or reactivate a disabled peer while restoring a snapshot.
func verifyRoster(path string, input io.Reader) error {
	s, err := load(path)
	if err != nil {
		return err
	}
	active, err := roster(input)
	if err != nil || len(active) != len(s.Clients) {
		return errState
	}
	for name, enabled := range active {
		if c, ok := s.Clients[name]; !ok || c.Disabled == enabled {
			return errState
		}
	}
	return nil
}

// Keep addresses stable across sorting, removal, disable, key rotation and import.
func (s *state) reconcile(active map[string]bool, rotate bool, reset string) error {
	if _, ok := active[reset]; reset != "" && (!ok || reset == "main") {
		return errors.New("unknown reset client")
	}
	if s.Clients == nil {
		s.Clients = make(map[string]client)
		rotate = true
	}
	if rotate {
		private, err := newPrivate()
		if err != nil {
			return err
		}
		s.Private, s.Header, s.Version = private, randomKey(), stateVersion
	}
	used := map[int]bool{2: true}
	for name, c := range s.Clients {
		if _, ok := active[name]; !ok {
			delete(s.Clients, name)
			continue
		}
		used[c.Slot] = true
	}
	names := make([]string, 0, len(active))
	for name := range active {
		names = append(names, name)
	}
	slices.Sort(names)
	slot := 3
	for _, name := range names {
		c, ok := s.Clients[name]
		if !ok {
			c.Slot = 2
			if name != "main" {
				for used[slot] {
					slot++
				}
				if slot > maxSlot {
					return errors.New("AmneziaWG subnet exhausted")
				}
				c.Slot, used[slot] = slot, true
			}
		}
		if !ok || rotate || reset == name {
			private, err := newPrivate()
			if err != nil {
				return err
			}
			c.Private, c.PSK = private, randomKey()
		}
		c.Disabled = !active[name]
		s.Clients[name] = c
	}
	return nil
}
