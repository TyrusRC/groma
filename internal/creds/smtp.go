package creds

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/TyrusRC/groma/internal/netutil"
	"net"
	"strings"
	"time"
)

const smtpDialTimeout = 5 * time.Second

// errSMTPThrottled marks a 421/454 greeting or reply.
var errSMTPThrottled = errors.New("smtp throttled")

// smtpSignalsThrottle reports 421 (service not available / too many
// connections), 454 (temporary authentication failure) or a lockout-like
// reply that is not a success.
func smtpSignalsThrottle(line string) bool {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "421") || strings.HasPrefix(line, "454") {
		return true
	}
	return !strings.HasPrefix(line, "2") && looksLikeLockout(line)
}

// CheckSMTP probes an SMTP service for weak AUTH credentials or open
// relay. It sends EHLO, checks for AUTH capability, and tries AUTH
// PLAIN with each pair. If no AUTH is advertised, it checks for open
// relay via MAIL FROM / RCPT TO.
func CheckSMTP(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
	attempts = normalizePairs(attempts)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	// First probe: check capabilities.
	hasAuth, err := smtpHasAuth(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
	}

	if !hasAuth {
		// Check for open relay.
		relay, err := smtpCheckOpenRelay(ctx, addr)
		if err != nil {
			return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
		}
		if relay {
			return &Hit{
				Service:  "smtp",
				User:     "",
				Password: "(open relay — no authentication required)",
			}, nil
		}
		return nil, nil
	}

	// Negative control: a server that accepts random credentials proves nothing.
	var guard lockoutGuard
	if len(attempts) > 0 {
		accepted, throttled, err := trySMTPAuth(ctx, addr, Pair{User: "groma-" + randomToken(), Password: randomToken()})
		if err != nil {
			return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
		}
		if accepted {
			return nil, nil
		}
		if err := guard.record(throttled); err != nil {
			return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
		}
	}
	for i, p := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, throttled, err := trySMTPAuth(ctx, addr, p)
		if err != nil {
			return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
		}
		if err := guard.record(throttled); err != nil {
			return nil, fmt.Errorf("creds: smtp %s: %w", addr, err)
		}
		if ok {
			return &Hit{Service: "smtp", User: p.User, Password: p.Password}, nil
		}
		if i < len(attempts)-1 {
			if err := sleepBetweenAttempts(ctx); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

func smtpDial(ctx context.Context, addr string) (net.Conn, *bufio.Reader, error) {
	dialCtx, cancel := context.WithTimeout(ctx, smtpDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dialing: %w", err)
	}
	conn.SetDeadline(time.Now().Add(smtpDialTimeout))
	r := bufio.NewReader(conn)
	// Read 220 banner.
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("reading banner: %w", err)
	}
	if !strings.HasPrefix(line, "220") {
		conn.Close()
		if smtpSignalsThrottle(line) {
			return nil, nil, fmt.Errorf("%w: banner %s", errSMTPThrottled, strings.TrimSpace(line))
		}
		return nil, nil, fmt.Errorf("unexpected banner: %s", strings.TrimSpace(line))
	}
	return conn, r, nil
}

func smtpHasAuth(ctx context.Context, addr string) (bool, error) {
	conn, r, err := smtpDial(ctx, addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("EHLO groma\r\n")); err != nil {
		return false, err
	}
	return smtpReadEHLOAuth(r)
}

func smtpReadEHLOAuth(r *bufio.Reader) (bool, error) {
	hasAuth := false
	for {
		line, err := netutil.ReadLineLimited(r, 0)
		if err != nil {
			return false, err
		}
		if strings.Contains(strings.ToUpper(line), "AUTH") {
			hasAuth = true
		}
		// "250 " (space, not dash) marks last line.
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	return hasAuth, nil
}

func trySMTPAuth(ctx context.Context, addr string, p Pair) (accepted, throttled bool, err error) {
	conn, r, err := smtpDial(ctx, addr)
	if errors.Is(err, errSMTPThrottled) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("EHLO groma\r\n")); err != nil {
		return false, false, err
	}
	if _, err := smtpReadEHLOAuth(r); err != nil {
		return false, false, err
	}

	// AUTH PLAIN: base64(\x00user\x00password)
	plain := "\x00" + p.User + "\x00" + p.Password
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	if _, err := fmt.Fprintf(conn, "AUTH PLAIN %s\r\n", encoded); err != nil {
		return false, false, err
	}
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return false, false, err
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "235") {
		return true, false, nil
	}
	return false, smtpSignalsThrottle(line), nil
}

func smtpCheckOpenRelay(ctx context.Context, addr string) (bool, error) {
	conn, r, err := smtpDial(ctx, addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("EHLO groma\r\n")); err != nil {
		return false, err
	}
	// Consume EHLO response.
	for {
		line, err := netutil.ReadLineLimited(r, 0)
		if err != nil {
			return false, err
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}

	if _, err := conn.Write([]byte("MAIL FROM:<test@example.com>\r\n")); err != nil {
		return false, err
	}
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(line, "250") {
		return false, nil
	}

	if _, err := conn.Write([]byte("RCPT TO:<test@example.org>\r\n")); err != nil {
		return false, err
	}
	line, err = netutil.ReadLineLimited(r, 0)
	if err != nil {
		return false, err
	}
	conn.Write([]byte("RSET\r\n"))
	conn.Write([]byte("QUIT\r\n"))
	return strings.HasPrefix(line, "250"), nil
}
