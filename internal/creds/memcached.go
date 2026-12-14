package creds

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

const memcachedDialTimeout = 5 * time.Second

// CheckMemcached probes a Memcached service for unauthenticated access.
// Sends "stats\r\n" — a reply with STAT lines means no authentication
// is required. Like CheckMongoDB, this ignores the pair list. SASL
// username/password auth (binary protocol) is not implemented; a server
// that demands SASL simply does not answer "stats" and yields no finding.
func CheckMemcached(ctx context.Context, host string, port int, _ []Pair) (*Hit, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := dialTCP(ctx, addr, memcachedDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("creds: memcached %s: dialing: %w", addr, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write([]byte("stats\r\n")); err != nil {
		return nil, fmt.Errorf("creds: memcached %s: sending stats: %w", addr, err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	// Close before the negative control dials again: a paced connection
	// holds a concurrency-gate slot until it is closed.
	conn.Close()
	if err != nil {
		return nil, nil // read error = can't determine, not a finding
	}
	resp := string(buf[:n])

	if strings.Contains(resp, "STAT ") {
		// Negative control: a random command must not also yield STAT
		// lines, otherwise this is not memcached (or answers everything).
		if memcachedAnswersAnything(ctx, addr) {
			return nil, nil
		}
		return &Hit{
			Service:  "memcached",
			User:     "",
			Password: "(none — no authentication required)",
			NoAuth:   true,
			Evidence: "stats answered with STAT lines without authentication",
		}, nil
	}
	return nil, nil
}

// memcachedAnswersAnything sends a nonsense command and reports whether the
// peer still replies with STAT lines. Real memcached answers "ERROR".
func memcachedAnswersAnything(ctx context.Context, addr string) bool {
	conn, err := dialTCP(ctx, addr, memcachedDialTimeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("groma" + randomToken() + "\r\n")); err != nil {
		return false
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	return strings.Contains(string(buf[:n]), "STAT ")
}
