package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
)

// The child receives only a bound socket and the public challenge. Do not
// inherit the installer's environment, account key, TLS key or node state.
func serveHTTP01(host, path, response string) error {
	file := os.NewFile(3, "http-01")
	if file == nil {
		return errors.New("missing HTTP-01 socket")
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0),
		Handler: http01Handler(host, path, response),
	}
	server.SetKeepAlivesEnabled(false)
	return server.Serve(listener)
}

func http01Handler(host, path, response string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || (r.Host != host && r.Host != host+":80") ||
			r.RequestURI != path || r.ContentLength != 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, response)
	})
}

func authorizeHTTP01(ctx context.Context, client *acme.Client, host, url string, challenges []*acme.Challenge) error {
	var challenge *acme.Challenge
	for _, c := range challenges {
		if c.Type == "http-01" {
			challenge = c
			break
		}
	}
	if challenge == nil {
		return errors.New("ACME server did not offer HTTP-01 for the subscription IP")
	}
	response, err := client.HTTP01ChallengeResponse(challenge.Token)
	if err != nil {
		return err
	}
	// Take the port before changing nftables. Keep the parent socket open
	// until the rule is gone so no existing web server is exposed or stopped.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: 80})
	if err != nil {
		return fmt.Errorf("HTTP-01 requires free TCP port 80: %w", err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		return err
	}
	defer file.Close()
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "feed-http", host, client.HTTP01ChallengePath(challenge.Token), response)
	cmd.Dir = "/"
	cmd.Env = []string{"GOMEMLIMIT=24MiB"}
	cmd.ExtraFiles = []*os.File{file}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cannot start unprivileged HTTP-01 listener: %w", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	// The kernel timeout also closes this exception after a crash or SIGKILL.
	if err := exec.CommandContext(ctx, "/usr/sbin/nft", "add", "element", "inet", "veiltrium", "acme_http", "{ 80 timeout 3m }").Run(); err != nil {
		return fmt.Errorf("cannot enable temporary HTTP-01 rule: %w", err)
	}
	defer func() {
		if err := exec.Command("/usr/sbin/nft", "delete", "element", "inet", "veiltrium", "acme_http", "{ 80 }").Run(); err != nil {
			fmt.Fprintln(os.Stderr, "HTTP-01 rule will expire automatically within three minutes")
		}
	}()
	if _, err := client.Accept(ctx, challenge); err != nil {
		return fmt.Errorf("ACME challenge: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, url); err != nil {
		return fmt.Errorf("ACME could not reach this IPv4 on TCP 80: %w", err)
	}
	return nil
}
