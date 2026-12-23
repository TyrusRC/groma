package audit

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// --rate covers the credentialed audits too: with the second's only token
// spent, an audit must wait instead of connecting. It must not hold a slot of
// the shared connection gate for the length of the session.
func TestAuditDialsWaitForTheRateLimit(t *testing.T) {
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	audits := map[string]func(ctx context.Context, port int) error{
		"ssh": func(ctx context.Context, port int) error {
			_, err := Dial(ctx, "127.0.0.1", Credentials{User: "u", Password: "p"}, Options{Port: port, DialTimeout: 2 * time.Second, KnownHostsPath: knownHosts})
			return err
		},
		"winrm https": func(ctx context.Context, port int) error {
			_, err := QueryWindows(ctx, "127.0.0.1", WinCredentials{User: "u", Password: "p"}, WinOptions{Port: port, Timeout: 2 * time.Second})
			return err
		},
		"winrm http": func(ctx context.Context, port int) error {
			_, err := QueryWindows(ctx, "127.0.0.1", WinCredentials{User: "u", Password: "p"}, WinOptions{Port: port, HTTP: true, Timeout: 2 * time.Second})
			return err
		},
	}
	for name, audit := range audits {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var accepted atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				c.Close()
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port

		limiter, gate := discovery.NewRateLimiter(1), make(chan struct{}, 1)
		if err := limiter.WaitHost(context.Background(), "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(discovery.WithPacing(context.Background(), limiter, gate), 200*time.Millisecond)
		if err := audit(ctx, port); err == nil {
			t.Errorf("%s: want an error", name)
		}
		cancel()
		if n := accepted.Load(); n != 0 {
			t.Errorf("%s: %d connection(s) ignored the rate limit", name, n)
		}

		_ = audit(discovery.WithPacing(context.Background(), nil, gate), port)
		if accepted.Load() == 0 {
			t.Errorf("%s: never connected without a rate limit", name)
		}
		if len(gate) != 0 {
			t.Errorf("%s: a gate slot was left taken", name)
		}
	}
}
