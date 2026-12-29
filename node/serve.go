package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

type counters struct {
	Up        uint64 `json:"up"`
	Down      uint64 `json:"down"`
	Handshake uint64 `json:"handshake"`
}

type snapshot struct {
	Instance string               `json:"instance"`
	Port     uint16               `json:"port"`
	Time     int64                `json:"time"`
	Clients  map[string]*counters `json:"clients"`
}

// IpcGet contains secrets and peer endpoints. Never write it to logs or disk.
func (cfg server) stats(raw, instance string) (snapshot, error) {
	names := make(map[string]string)
	for name, p := range cfg.Peers {
		names[hex.EncodeToString(p.Public)] = name
	}
	s := snapshot{Instance: instance, Time: time.Now().Unix(), Clients: make(map[string]*counters)}
	var c *counters
	invalid := errors.New("running AmneziaWG configuration does not match the saved peers")
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "listen_port":
			p, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return snapshot{}, invalid
			}
			s.Port = uint16(p)
		case "public_key":
			name, ok := names[v]
			if !ok || s.Clients[name] != nil {
				return snapshot{}, invalid
			}
			c = &counters{}
			s.Clients[name] = c
		case "rx_bytes", "tx_bytes", "last_handshake_time_sec":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil || c == nil {
				return snapshot{}, invalid
			}
			switch k {
			case "rx_bytes":
				c.Up = n
			case "tx_bytes":
				c.Down = n
			case "last_handshake_time_sec":
				c.Handshake = n
			}
		}
	}
	if len(s.Clients) != len(names) || s.Port != cfg.Network.Port {
		return snapshot{}, invalid
	}
	return s, nil
}

func notifyReady() error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

// There is deliberately no UAPI socket. systemd supplies just the server
// credential, and readiness requires a real TUN, UDP listener and peer list.
func serve() error {
	creds, runtime := os.Getenv("CREDENTIALS_DIRECTORY"), os.Getenv("RUNTIME_DIRECTORY")
	if !filepath.IsAbs(creds) || !filepath.IsAbs(runtime) {
		return errors.New("missing service directories")
	}
	var cfg server
	if err := readJSON(filepath.Join(creds, "server.json"), &cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	t, err := attach(cfg.Network.MTU)
	if err != nil {
		return fmt.Errorf("create %s: %w", tunnelName, err)
	}
	d := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer d.Close()
	if err := d.IpcSet(cfg.uapi()); err != nil {
		return errors.New("AmneziaWG rejected the server configuration")
	}
	if err := d.Up(); err != nil {
		return fmt.Errorf("open AmneziaWG UDP socket: %w", err)
	}
	instance := hex.EncodeToString(randomKey()[:16])
	record := func() error {
		raw, err := d.IpcGet()
		if err != nil {
			return errors.New("cannot read AmneziaWG counters")
		}
		s, err := cfg.stats(raw, instance)
		if err != nil {
			return err
		}
		return writeJSON(filepath.Join(runtime, "traffic.json"), s)
	}
	if err := record(); err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return fmt.Errorf("notify systemd: %w", err)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return record()
		case <-d.Wait():
			return errors.New("AmneziaWG interface stopped")
		case <-ticker.C:
			if err := record(); err != nil {
				return err
			}
		}
	}
}
