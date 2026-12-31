// veiltrium-node owns the protocol-specific work. The installer remains the
// sole writer of the client registry and coordinates rollback across services.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

func plan(args []string, input io.Reader) error {
	f := flag.NewFlagSet("plan", flag.ContinueOnError)
	path := f.String("state", "", "saved root state")
	out := f.String("out", "", "private staging directory")
	reset := f.String("reset", "", "replace one client's keys")
	rotate := f.Bool("rotate", false, "replace all keys")
	discover := f.Bool("discover", false, "check network settings")
	enabled := f.Bool("enabled", true, "enable AmneziaWG")
	managed := f.Bool("managed", false, "the current service is running")
	reserved := f.String("reserved", "", "ports to avoid")
	port := f.Int("port", 0, "UDP port")
	mtu := f.Int("mtu", -1, "tunnel MTU (0 to detect again)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *out == "" || *path == "" || f.NArg() != 0 {
		return errors.New("specify --state and --out")
	}
	active, err := roster(input)
	if err != nil {
		return err
	}
	s, err := load(*path)
	if err != nil {
		if !os.IsNotExist(err) || !*discover || !*enabled {
			return err
		}
		s = state{}
	}
	s.Enabled = *enabled
	if *discover && s.Enabled {
		if err := s.Network.discover(*port, *mtu, *reserved, *managed); err != nil {
			return err
		}
	}
	if err := s.reconcile(active, *rotate, *reset); err != nil {
		return err
	}
	cfg, err := s.config()
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*out, "amneziawg.json"), s); err != nil {
		return err
	}
	if s.Enabled {
		return writeJSON(filepath.Join(*out, "server.json"), cfg)
	}
	return nil
}

func version() (string, error) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/amnezia-vpn/amneziawg-go/v3" && d.Replace == nil {
				return d.Version, nil
			}
		}
	}
	return "", errors.New("AmneziaWG dependency version unavailable")
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("expected a command")
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "version":
		v, err := version()
		if err != nil {
			return err
		}
		fmt.Println(v)
		return nil
	case "feed-acme":
		if len(args) == 1 {
			return renewIPCertificate(args[0])
		}
	case "feed-http":
		if len(args) == 3 {
			return serveHTTP01(args[0], args[1], args[2])
		}
	case "feed-check":
		if len(args) == 3 {
			_, err := feedCertificate(args[0], args[1], args[2])
			return err
		}
	case "feed":
		if len(args) == 2 {
			return serveFeeds(args[0], args[1])
		}
	case "plan":
		return plan(args, os.Stdin)
	case "setup":
		if len(args) == 2 {
			return setup(args[0], args[1])
		}
	case "teardown":
		return teardown()
	case "serve":
		return serve()
	case "routes":
		if len(args) == 1 {
			return refresh(args[0], ripeURL, time.Now().UTC(), 2*time.Second)
		}
	case "routes-date":
		if len(args) == 1 {
			policy, _, err := cachedRoutes(args[0], time.Now().UTC())
			if err != nil {
				return err
			}
			fmt.Println(policy.Date)
			return nil
		}
	case "verify-roster":
		if len(args) == 1 {
			return verifyRoster(args[0], os.Stdin)
		}
	case "same-node":
		if len(args) == 2 {
			a, err := load(args[0])
			if err != nil {
				return err
			}
			b, err := load(args[1])
			if err != nil {
				return err
			}
			if !bytes.Equal(a.Private, b.Private) || !bytes.Equal(a.Header, b.Header) {
				return errors.New("AmneziaWG identity mismatch")
			}
			return nil
		}
	case "info":
		if len(args) == 1 {
			s, err := load(args[0])
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(struct {
				Enabled bool    `json:"enabled"`
				Network network `json:"network"`
				Active  int     `json:"active"`
			}{s.Enabled, s.Network, activeCount(s)})
		}
	case "profile":
		if len(args) == 3 || len(args) == 4 {
			s, err := load(args[0])
			if err != nil {
				return err
			}
			allowed := "0.0.0.0/0, ::/0"
			if len(args) == 4 {
				policy, _, err := cachedRoutes(args[3], time.Now().UTC())
				if err != nil {
					return err
				}
				allowed, err = policy.allowedIPs(args[2])
				if err != nil {
					return err
				}
			}
			return s.profile(os.Stdout, args[1], args[2], allowed)
		}
	}
	return errors.New("unknown command or incorrect number of arguments")
}

func activeCount(s state) int {
	n := 0
	for _, c := range s.Clients {
		if !c.Disabled {
			n++
		}
	}
	return n
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "veiltrium-node:", err)
		os.Exit(1)
	}
}
