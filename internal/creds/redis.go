package creds

import (
	"bufio"
	"context"
	"fmt"
	"github.com/TyrusRC/groma/internal/netutil"
	"net"
	"strings"
	"time"
)

const redisDialTimeout = 5 * time.Second

// CheckRedis probes a Redis service for default/no-auth access. It
// first tries PING without authentication — a reply of +PONG means no
// password is required at all (the most common Redis misconfiguration).
// If the server demands AUTH, each pair's Password is tried; the User
// field is used for Redis 6+ ACL mode (AUTH user pass) when a plain
// AUTH <password> fails with a wrong-number-of-arguments error.
func CheckRedis(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
	attempts = normalizePairs(attempts)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	noAuth, err := redisProbeNoAuth(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
	}
	if noAuth {
		return &Hit{
			Service:  "redis",
			User:     "",
			Password: "(none — no authentication required)",
		}, nil
	}

	// Negative control: a server that accepts a random AUTH proves nothing.
	var guard lockoutGuard
	if len(attempts) > 0 {
		accepted, throttled, err := tryRedisAuth(ctx, addr, Pair{User: attempts[0].User, Password: randomToken()})
		if err != nil {
			return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
		}
		if accepted {
			return nil, nil
		}
		if err := guard.record(throttled); err != nil {
			return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
		}
	}
	for i, p := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, throttled, err := tryRedisAuth(ctx, addr, p)
		if err != nil {
			return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
		}
		if err := guard.record(throttled); err != nil {
			return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
		}
		if ok {
			return &Hit{Service: "redis", User: p.User, Password: p.Password}, nil
		}
		if i < len(attempts)-1 {
			if err := sleepBetweenAttempts(ctx); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

func redisProbeNoAuth(ctx context.Context, addr string) (bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, redisDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return false, fmt.Errorf("dialing: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(redisDialTimeout))

	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false, fmt.Errorf("sending PING: %w", err)
	}
	r := bufio.NewReader(conn)
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return false, fmt.Errorf("reading PING reply: %w", err)
	}
	return strings.TrimSpace(line) == "+PONG", nil
}

func tryRedisAuth(ctx context.Context, addr string, p Pair) (accepted, throttled bool, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, redisDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return false, false, fmt.Errorf("dialing: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(redisDialTimeout))

	r := bufio.NewReader(conn)

	// Plain AUTH <password> (Redis < 6 and 6+ without ACL).
	if _, err := fmt.Fprintf(conn, "AUTH %s\r\n", p.Password); err != nil {
		return false, false, err
	}
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return false, false, err
	}
	line = strings.TrimSpace(line)
	if line == "+OK" {
		return true, false, nil
	}

	// Redis 6+ ACL mode: AUTH <user> <password>.
	if p.User != "" && strings.Contains(line, "wrong number of arguments") {
		conn.Close()
		dialCtx2, cancel2 := context.WithTimeout(ctx, redisDialTimeout)
		defer cancel2()
		conn2, err := (&net.Dialer{}).DialContext(dialCtx2, "tcp", addr)
		if err != nil {
			return false, false, err
		}
		defer conn2.Close()
		conn2.SetDeadline(time.Now().Add(redisDialTimeout))
		if _, err := fmt.Fprintf(conn2, "AUTH %s %s\r\n", p.User, p.Password); err != nil {
			return false, false, err
		}
		r2 := bufio.NewReader(conn2)
		line2, err := netutil.ReadLineLimited(r2, 0)
		if err != nil {
			return false, false, err
		}
		line2 = strings.TrimSpace(line2)
		return line2 == "+OK", redisSignalsThrottle(line2), nil
	}
	return false, redisSignalsThrottle(line), nil
}

// redisSignalsThrottle reports an error reply that reads like a brute-force
// guard or client-limit ("too many failed", "max number of clients").
func redisSignalsThrottle(line string) bool {
	if !strings.HasPrefix(line, "-") {
		return false
	}
	lower := strings.ToLower(line)
	return looksLikeLockout(lower) || strings.Contains(lower, "max number of clients") || strings.Contains(lower, "max auth")
}
