package creds

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// startSSHServer runs a minimal SSH server whose password callback is accept.
func startSSHServer(t *testing.T, accept func(user, pass string) bool) (string, int) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if accept(c.User(), string(pw)) {
			return nil, nil
		}
		return nil, errRejected
	}}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				go func() {
					for ch := range chans {
						ch.Reject(ssh.Prohibited, "no")
					}
				}()
				sc.Wait()
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

type rejectedError struct{}

func (rejectedError) Error() string { return "rejected" }

var errRejected = rejectedError{}

func TestCheckSSHFindsDefaultCredential(t *testing.T) {
	host, port := startSSHServer(t, func(u, p string) bool { return u == "root" && p == "toor" })
	hit, err := CheckSSH(context.Background(), host, port, []Pair{{"root", "root"}, {"root", "toor"}})
	if err != nil || hit == nil || hit.Password != "toor" {
		t.Fatalf("want toor hit, got %+v %v", hit, err)
	}
}

func TestCheckSSHSkipsAcceptAnythingHoneypot(t *testing.T) {
	host, port := startSSHServer(t, func(string, string) bool { return true })
	hit, err := CheckSSH(context.Background(), host, port, []Pair{{"root", "root"}})
	if err != nil || hit != nil {
		t.Fatalf("honeypot must not yield a hit: %+v %v", hit, err)
	}
}

func TestCheckSSHTarpitDoesNotHang(t *testing.T) {
	old := sshHandshakeTimeout
	sshHandshakeTimeout = 300 * time.Millisecond
	defer func() { sshHandshakeTimeout = old }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // accept, never speak
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	done := make(chan struct{})
	go func() {
		CheckSSH(context.Background(), host, port, []Pair{{"root", "root"}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CheckSSH hung on a tarpit")
	}
}
