package creds

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

const redisDialTimeout = 5 * time.Second

// redisInfoWait bounds the read-only INFO server read after a +PONG.
const redisInfoWait = 2 * time.Second

// maxRedisInfoLines bounds how many INFO lines are scanned for the version.
const maxRedisInfoLines = 64

// redisAccess is what an unauthenticated PING revealed.
type redisAccess int

const (
	redisAccessUnknown      redisAccess = iota // not a recognisable answer
	redisAccessOpen                            // commands run without AUTH
	redisAccessAuthRequired                    // -NOAUTH / -DENIED
)

var redisVersionValue = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-]{0,31}$`)

// CheckRedis probes a Redis service for default/no-auth access. It
// first sends PING without authentication — a reply of +PONG means no
// password is required at all (the most common Redis misconfiguration),
// reported as a NoAuth hit whose evidence is the redis_version line of a
// read-only INFO server and nothing else. -NOAUTH/-DENIED means
// authentication is required, and each pair's Password is tried after a
// random-password negative control; the User field is used for Redis 6+
// ACL mode (AUTH user pass) when a plain AUTH <password> fails with a
// wrong-number-of-arguments error. Only PING, INFO server and AUTH are
// ever sent: never a command that reads keys or changes configuration.
func CheckRedis(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
	attempts = normalizePairs(attempts)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	access, evidence, err := redisProbeAccess(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("creds: redis %s: %w", addr, err)
	}
	if access == redisAccessOpen {
		return &Hit{
			Service:  "redis",
			User:     "",
			Password: "(none — no authentication required)",
			NoAuth:   true,
			Evidence: evidence,
		}, nil
	}

	// Negative control: a server that accepts a random AUTH proves nothing.
	var guard lockoutGuard
	if len(attempts) > 0 {
		accepted, throttled, err := tryRedisAuth(ctx, addr, Pair{User: redisControlUser(attempts[0].User), Password: randomToken()})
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

// redisProbeAccess sends PING without credentials and classifies the
// reply. On an open server (or one whose PING is renamed but whose INFO
// answers) it also reads INFO server and returns the evidence: what
// answered, plus the sanitized redis_version line only.
func redisProbeAccess(ctx context.Context, addr string) (redisAccess, string, error) {
	conn, err := dialTCP(ctx, addr, redisDialTimeout)
	if err != nil {
		return redisAccessUnknown, "", fmt.Errorf("dialing: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(redisDialTimeout))

	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return redisAccessUnknown, "", fmt.Errorf("sending PING: %w", err)
	}
	r := bufio.NewReader(conn)
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return redisAccessUnknown, "", fmt.Errorf("reading PING reply: %w", err)
	}
	line = strings.TrimSpace(line)
	if redisAuthRequired(line) {
		return redisAccessAuthRequired, "", nil
	}
	pong := line == "+PONG"

	conn.SetDeadline(time.Now().Add(redisInfoWait))
	version := ""
	if _, err := conn.Write([]byte("INFO server\r\n")); err == nil {
		version = readRedisVersion(r)
	}
	switch {
	case pong && version != "":
		return redisAccessOpen, "PING answered +PONG without AUTH; INFO server answered: redis_version:" + version, nil
	case pong:
		return redisAccessOpen, "PING answered +PONG without AUTH", nil
	case version != "":
		return redisAccessOpen, "INFO server answered without AUTH: redis_version:" + version, nil
	}
	return redisAccessUnknown, "", nil
}

// redisAuthRequired recognises the replies of a server that demands AUTH
// (-NOAUTH) or refuses unauthenticated remote clients (-DENIED, protected
// mode).
func redisAuthRequired(line string) bool {
	return strings.HasPrefix(line, "-NOAUTH") || strings.HasPrefix(line, "-DENIED")
}

// readRedisVersion reads an INFO bulk reply line by line (bounded) and
// returns only the redis_version value, validated; any other line is
// discarded unread by the caller.
func readRedisVersion(r *bufio.Reader) string {
	first, err := netutil.ReadLineLimited(r, 0)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(first), "$") {
		return ""
	}
	for i := 0; i < maxRedisInfoLines; i++ {
		line, err := netutil.ReadLineLimited(r, 0)
		if err != nil {
			return ""
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "redis_version:"); ok {
			v = netutil.SanitizeText(v, 32)
			if redisVersionValue.MatchString(v) {
				return v
			}
			return ""
		}
	}
	return ""
}

func tryRedisAuth(ctx context.Context, addr string, p Pair) (accepted, throttled bool, err error) {
	conn, err := dialTCP(ctx, addr, redisDialTimeout)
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
		conn2, err := dialTCP(ctx, addr, redisDialTimeout)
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

// redisControlUser is the negative control's user: none for a legacy
// password-only AUTH (no account to lock), otherwise a random ACL user, never
// a real one.
func redisControlUser(firstUser string) string {
	if firstUser == "" {
		return ""
	}
	return negativeControlUser()
}
