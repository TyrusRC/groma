package creds

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// throttleServer runs handler for every accepted connection and counts them.
func throttleServer(t *testing.T, handler func(conn net.Conn)) (host string, port int, conns *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	conns = new(atomic.Int32)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				handler(conn)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port, conns
}

func fastAttempts(t *testing.T) {
	t.Helper()
	old := attemptDelay
	attemptDelay = time.Millisecond
	t.Cleanup(func() { attemptDelay = old })
}

func manyPairs(n int) []Pair {
	pairs := make([]Pair, n)
	for i := range pairs {
		pairs[i] = Pair{User: fmt.Sprintf("user%d", i), Password: fmt.Sprintf("pw%d", i)}
	}
	return pairs
}

// assertThrottled checks the probe stopped with ErrLockoutSuspected after
// no more than the control login plus the consecutive-signal limit.
func assertThrottled(t *testing.T, hit *Hit, err error, conns *atomic.Int32) {
	t.Helper()
	if hit != nil {
		t.Fatalf("unexpected hit: %+v", hit)
	}
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("err = %v, want ErrLockoutSuspected", err)
	}
	if got := conns.Load(); got > int32(maxConsecutiveLockoutSignals)+1 {
		t.Errorf("%d connections made, want at most %d", got, maxConsecutiveLockoutSignals+1)
	}
}

func readLines(conn net.Conn, handle func(line string, w io.Writer) bool) {
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !handle(strings.TrimSpace(line), conn) {
			return
		}
	}
}

func TestCheckSSHStopsWhenServerDropsConnections(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {}) // closes immediately
	hit, err := CheckSSH(context.Background(), host, port, manyPairs(5))
	assertThrottled(t, hit, err, conns)
}

func TestErrSignalsLockout(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{io.EOF, true},
		{fmt.Errorf("ssh: handshake failed: %w", io.EOF), true},
		{errors.New("read tcp: connection reset by peer"), true},
		{errors.New("ssh: disconnect, reason 2: Too many authentication failures"), true},
		{errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"), false},
		{nil, false},
	}
	for _, c := range cases {
		if got := errSignalsLockout(c.err); got != c.want {
			t.Errorf("errSignalsLockout(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestCheckMySQLStopsOnHostBlocked(t *testing.T) {
	fastAttempts(t)
	for _, code := range []uint16{1129, 1226} {
		host, port, conns := throttleServer(t, func(conn net.Conn) {
			payload := append([]byte{0xFF, byte(code), byte(code >> 8)}, "#HY000Host is blocked"...)
			conn.Write(append([]byte{byte(len(payload)), 0, 0, 0}, payload...))
		})
		hit, err := CheckMySQL(context.Background(), host, port, manyPairs(5))
		assertThrottled(t, hit, err, conns)
	}
}

func TestParseMySQLError(t *testing.T) {
	e := parseMySQLError(append([]byte{0xFF, 0x69, 0x04}, "#HY000blocked"...))
	if e.code != 1129 || e.message != "blocked" || !e.isThrottle() {
		t.Errorf("parsed %+v", e)
	}
	if parseMySQLError([]byte{0xFF, 0x15, 0x04}).isThrottle() { // 1045 access denied
		t.Error("1045 must not be a throttle")
	}
}

func pgErrorMessage(sqlState, message string) []byte {
	body := "SFATAL\x00C" + sqlState + "\x00M" + message + "\x00\x00"
	msg := []byte{'E', 0, 0, 0, byte(4 + len(body))}
	return append(msg, body...)
}

func TestCheckPostgresStopsOnTooManyConnections(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		buf := make([]byte, 512)
		conn.Read(buf)
		conn.Write(pgErrorMessage("53300", "sorry, too many clients already"))
	})
	hit, err := CheckPostgres(context.Background(), host, port, manyPairs(5))
	assertThrottled(t, hit, err, conns)
}

func TestCheckPostgresHBARejectIsNotLockout(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		buf := make([]byte, 512)
		conn.Read(buf)
		conn.Write(pgErrorMessage("28000", "no pg_hba.conf entry for host"))
	})
	hit, err := CheckPostgres(context.Background(), host, port, manyPairs(3))
	if hit != nil || err != nil {
		t.Fatalf("hit=%v err=%v, want nil, nil", hit, err)
	}
	if got := conns.Load(); got != 4 { // control + 3 pairs, none cut short
		t.Errorf("connections = %d, want 4", got)
	}
}

func TestCheckRedisStopsOnTooManyFailed(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		readLines(conn, func(line string, w io.Writer) bool {
			if line == "PING" {
				fmt.Fprint(w, "-NOAUTH Authentication required.\r\n")
				return true
			}
			fmt.Fprint(w, "-ERR too many failed authentication attempts\r\n")
			return true
		})
	})
	hit, err := CheckRedis(context.Background(), host, port, manyPairs(5))
	// PING connection is not an auth attempt, so allow one extra.
	if hit != nil || !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("hit=%v err=%v", hit, err)
	}
	if got := conns.Load(); got > int32(maxConsecutiveLockoutSignals)+2 {
		t.Errorf("%d connections, want at most %d", got, maxConsecutiveLockoutSignals+2)
	}
}

func TestCheckRedisWrongPassIsNotLockout(t *testing.T) {
	fastAttempts(t)
	host, port, _ := throttleServer(t, func(conn net.Conn) {
		readLines(conn, func(line string, w io.Writer) bool {
			if line == "PING" {
				fmt.Fprint(w, "-NOAUTH Authentication required.\r\n")
			} else {
				fmt.Fprint(w, "-WRONGPASS invalid username-password pair\r\n")
			}
			return true
		})
	})
	hit, err := CheckRedis(context.Background(), host, port, manyPairs(3))
	if hit != nil || err != nil {
		t.Fatalf("hit=%v err=%v, want nil, nil", hit, err)
	}
}

func TestCheckSMTPStopsOnThrottle(t *testing.T) {
	fastAttempts(t)
	for _, reply := range []string{"454 4.7.0 Temporary authentication failure", "421 4.7.0 too many connections"} {
		host, port, conns := throttleServer(t, func(conn net.Conn) {
			fmt.Fprint(conn, "220 fake smtp\r\n")
			readLines(conn, func(line string, w io.Writer) bool {
				switch {
				case strings.HasPrefix(line, "EHLO"):
					fmt.Fprint(w, "250-fake\r\n250 AUTH PLAIN\r\n")
				case strings.HasPrefix(line, "AUTH"):
					fmt.Fprint(w, reply+"\r\n")
				}
				return true
			})
		})
		hit, err := CheckSMTP(context.Background(), host, port, manyPairs(5))
		if hit != nil || !errors.Is(err, ErrLockoutSuspected) {
			t.Fatalf("reply %q: hit=%v err=%v", reply, hit, err)
		}
		// 1 capability probe + control + 1 pair.
		if got := conns.Load(); got > int32(maxConsecutiveLockoutSignals)+1+1 {
			t.Errorf("reply %q: %d connections", reply, got)
		}
	}
}

func TestCheckSMTPStopsOnThrottledBanner(t *testing.T) {
	fastAttempts(t)
	// First connection advertises AUTH; later ones answer 421 at the banner.
	var seen atomic.Int32
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		if seen.Add(1) > 1 {
			fmt.Fprint(conn, "421 too many connections\r\n")
			return
		}
		fmt.Fprint(conn, "220 fake smtp\r\n")
		readLines(conn, func(line string, w io.Writer) bool {
			fmt.Fprint(w, "250 AUTH PLAIN\r\n")
			return true
		})
	})
	hit, err := CheckSMTP(context.Background(), host, port, manyPairs(5))
	if hit != nil || !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("hit=%v err=%v", hit, err)
	}
	if got := conns.Load(); got > 4 {
		t.Errorf("%d connections", got)
	}
}

func TestCheckTelnetStopsOnThrottle(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		fmt.Fprint(conn, "Login: ")
		r := bufio.NewReader(conn)
		r.ReadString('\n')
		fmt.Fprint(conn, "Password: ")
		r.ReadString('\n')
		fmt.Fprint(conn, "Too many failed logins, try again later\r\n")
	})
	hit, err := CheckTelnet(context.Background(), host, port, manyPairs(5))
	assertThrottled(t, hit, err, conns)
}

func TestCheckerEntryPointsCapPairs(t *testing.T) {
	fastAttempts(t)
	host, port, conns := throttleServer(t, func(conn net.Conn) {
		fmt.Fprint(conn, "220 fake ftp ready\r\n")
		readLines(conn, func(line string, w io.Writer) bool {
			if strings.HasPrefix(line, "USER") {
				fmt.Fprint(w, "530 Login incorrect\r\n")
			}
			return true
		})
	})
	hit, err := CheckFTP(context.Background(), host, port, manyPairs(30))
	if hit != nil || err != nil {
		t.Fatalf("hit=%v err=%v", hit, err)
	}
	if got := conns.Load(); got != maxPairsPerService+1 { // control + capped pairs
		t.Errorf("connections = %d, want %d", got, maxPairsPerService+1)
	}
}
