package creds

import (
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshHandshakeTimeout bounds the whole SSH handshake + auth after the TCP
// connect, so a tarpit that accepts and then goes silent cannot hang a scan.
var sshHandshakeTimeout = 15 * time.Second

// CheckSSH tries each pair against an SSH service and stops at the first
// accepted login. Host key verification is intentionally skipped here —
// unlike internal/audit's credentialed pass (a real admin session using
// real operator credentials, which DOES verify the host key), this is a
// one-shot probe using a publicly known default password against a host
// the operator already targeted; a relayed probe reveals nothing the
// scan didn't already know. Trading that verification away buys a check
// that works on a freshly discovered, never-before-seen host.
//
// Before trying any default pair it logs in with a random password: a
// server that accepts that is a honeypot or accepts-anything device, and
// reporting its "default credentials" would be a false positive.
func CheckSSH(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
	attempts = normalizePairs(attempts)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	if len(attempts) == 0 {
		return nil, nil
	}
	var guard lockoutGuard
	accepted, throttled, err := sshTryLogin(ctx, addr, Pair{User: attempts[0].User, Password: randomToken()})
	if err != nil {
		return nil, err
	}
	if accepted {
		return nil, nil
	}
	if err := guard.record(throttled); err != nil {
		return nil, fmt.Errorf("creds: ssh %s: %w", addr, err)
	}
	for i, p := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		accepted, throttled, err := sshTryLogin(ctx, addr, p)
		if err != nil {
			return nil, err
		}
		if err := guard.record(throttled); err != nil {
			return nil, fmt.Errorf("creds: ssh %s: %w", addr, err)
		}
		if accepted {
			return &Hit{Service: "ssh", User: p.User, Password: p.Password}, nil
		}
		if i < len(attempts)-1 {
			if err := sleepBetweenAttempts(ctx); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

// sshTryLogin performs one password login. A rejected login is
// (false, false, nil); throttled is set when the server dropped the
// connection or said "too many authentication failures"; only dial failures
// return an error.
func sshTryLogin(ctx context.Context, addr string, p Pair) (accepted, throttled bool, err error) {
	conf := &ssh.ClientConfig{
		User:            p.User,
		Auth:            []ssh.AuthMethod{ssh.Password(p.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	dialCtx, cancel := context.WithTimeout(ctx, conf.Timeout)
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	cancel()
	if err != nil {
		return false, false, fmt.Errorf("creds: dialing %s: %w", addr, err)
	}
	defer conn.Close()

	// Close the connection when ctx ends so a blocked handshake returns.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()

	if err := conn.SetDeadline(time.Now().Add(sshHandshakeTimeout)); err != nil {
		return false, false, fmt.Errorf("creds: %s: %w", addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, conf)
	if err != nil {
		return false, errSignalsLockout(err) && ctx.Err() == nil, nil
	}
	_ = conn.SetDeadline(time.Time{})
	ssh.NewClient(sshConn, chans, reqs).Close()
	return true, false, nil
}
