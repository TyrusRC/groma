package creds

import (
	"bufio"
	"context"
	"fmt"
	"github.com/TyrusRC/groma/internal/netutil"
	"net"
	"strconv"
	"strings"
	"time"
)

const ftpDialTimeout = 5 * time.Second

// CheckFTP tries each pair against an FTP service (RFC 959 USER/PASS)
// and stops at the first "230" (logged in) reply.
func CheckFTP(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
	attempts = normalizePairs(attempts)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	// Negative control: a random user/password must be refused, otherwise
	// the server accepts anything and a "default" login proves nothing.
	if len(attempts) > 0 {
		accepted, _, err := tryFTPLogin(ctx, addr, Pair{User: "groma-" + randomToken(), Password: randomToken()})
		if err != nil {
			return nil, fmt.Errorf("creds: ftp %s: %w", addr, err)
		}
		if accepted {
			return nil, nil
		}
	}
	var guard lockoutGuard
	for i, p := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, lockedOut, err := tryFTPLogin(ctx, addr, p)
		if err != nil {
			return nil, fmt.Errorf("creds: ftp %s: %w", addr, err)
		}
		if err := guard.record(lockedOut); err != nil {
			return nil, fmt.Errorf("creds: ftp %s: %w", addr, err)
		}
		if ok {
			return &Hit{Service: "ftp", User: p.User, Password: p.Password}, nil
		}
		if i < len(attempts)-1 {
			if err := sleepBetweenAttempts(ctx); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

func tryFTPLogin(ctx context.Context, addr string, p Pair) (accepted, lockedOut bool, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, ftpDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return false, false, fmt.Errorf("dialing: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(ftpDialTimeout))

	r := bufio.NewReader(conn)
	if _, _, err := ftpReply(r); err != nil { // banner
		return false, false, fmt.Errorf("reading banner: %w", err)
	}

	if err := ftpSend(conn, "USER "+p.User); err != nil {
		return false, false, err
	}
	code, line, err := ftpReply(r)
	if err != nil {
		return false, false, fmt.Errorf("reading USER reply: %w", err)
	}
	if code == 230 {
		return true, false, nil // server logged the user in without a password
	}
	if code != 331 { // 331 = "need password"
		return false, ftpSignalsLockout(code, line), nil
	}

	if err := ftpSend(conn, "PASS "+p.Password); err != nil {
		return false, false, err
	}
	code, line, err = ftpReply(r)
	if err != nil {
		return false, false, fmt.Errorf("reading PASS reply: %w", err)
	}
	return code == 230, ftpSignalsLockout(code, line), nil
}

// ftpSignalsLockout reports a 421 (service not available, often a
// connection throttle) or a reply whose text reads like a lockout.
func ftpSignalsLockout(code int, line string) bool {
	return code == 421 || (code != 230 && looksLikeLockout(line))
}

func ftpSend(conn net.Conn, line string) error {
	_, err := conn.Write([]byte(line + "\r\n"))
	return err
}

// ftpReply reads one FTP reply line and parses its 3-digit status code.
// Multi-line replies ("230-...") are not followed — the status code on
// the first line is enough to decide success/failure here.
func ftpReply(r *bufio.Reader) (int, string, error) {
	line, err := netutil.ReadLineLimited(r, 0)
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("reply too short: %q", line)
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, fmt.Errorf("non-numeric reply code: %q", line)
	}
	return code, line, nil
}
