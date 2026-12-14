package creds

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func noAttemptDelay(t *testing.T) {
	t.Helper()
	old := attemptDelay
	attemptDelay = 0
	t.Cleanup(func() { attemptDelay = old })
}

// loginLog records the users a fake server saw, in order.
type loginLog struct {
	mu    sync.Mutex
	users []string
}

func (l *loginLog) add(u string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users = append(l.users, u)
}

func (l *loginLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.users...)
}

// fakeMSSQLReplying answers every LOGIN7 with an ERROR token numbered
// errNumber and records each login's user.
func fakeMSSQLReplying(t *testing.T, errNumber uint32, log *loginLog) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var hdr [8]byte
				if _, err := mongoReadFull(conn, hdr[:]); err != nil {
					return
				}
				body := make([]byte, int(binary.BigEndian.Uint16(hdr[2:4]))-8)
				if _, err := mongoReadFull(conn, body); err != nil {
					return
				}
				user, _ := fakeMSSQLExtractCreds(body)
				log.add(user)
				msg := toUTF16LE("Login failed")
				payload := []byte{0xAA, 0, 0}
				payload = binary.LittleEndian.AppendUint32(payload, errNumber)
				payload = append(payload, 1, 14, byte(len(msg)/2), 0)
				payload = append(payload, msg...)
				sendTDSResponse(conn, payload)
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestMSSQLStopsOnAccountLockedOut(t *testing.T) {
	noAttemptDelay(t)
	var log loginLog
	host, port := fakeMSSQLReplying(t, mssqlErrAccountLockedOut, &log)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := CheckMSSQL(ctx, host, port, DefaultPairs["mssql"])
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("err = %v, want ErrLockoutSuspected", err)
	}
	if n := len(log.list()); n != 1 {
		t.Errorf("logins after a lockout reply = %d, want 1 (stop at once)", n)
	}
}

func TestMSSQLCapsAttemptsPerAccount(t *testing.T) {
	noAttemptDelay(t)
	var log loginLog
	host, port := fakeMSSQLReplying(t, 18456, &log)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if hit, err := CheckMSSQL(ctx, host, port, DefaultPairs["mssql"]); hit != nil || err != nil {
		t.Fatalf("CheckMSSQL = %v, %v", hit, err)
	}
	users := log.list()
	sa := 0
	for _, u := range users[1:] {
		if u == "sa" {
			sa++
		}
	}
	if sa > maxAttemptsPerAccount {
		t.Errorf("sa tried %d times, cap is %d", sa, maxAttemptsPerAccount)
	}
	if len(users) == 0 || users[0] == "sa" {
		t.Errorf("negative control must use a random user, saw %q", users)
	}
}

func TestCapPerAccount(t *testing.T) {
	in := []Pair{{"a", "1"}, {"a", "2"}, {"b", "1"}, {"a", "3"}, {"a", "4"}, {"a", "5"}}
	got := capPerAccount(in, 2)
	want := []Pair{{"a", "1"}, {"a", "2"}, {"b", "1"}}
	if len(got) != len(want) {
		t.Fatalf("capPerAccount = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("capPerAccount = %v, want %v", got, want)
		}
	}
}

func TestDefaultPairsForLockoutServicesStayUnderTheCap(t *testing.T) {
	for _, svc := range []string{"mssql", "ldap", "vnc"} {
		pairs := capPerAccount(PairsFor(svc), maxAttemptsPerAccount)
		perUser := map[string]int{}
		for _, p := range pairs {
			perUser[p.User]++
			if perUser[p.User] > maxAttemptsPerAccount {
				t.Errorf("%s: %q tried more than %d times", svc, p.User, maxAttemptsPerAccount)
			}
		}
	}
}

// The per-host budget is shared by every port of a service family: a host
// exposing SSH on two ports gets at most maxPairsPerService pairs in all.
func TestHostBudgetIsPerFamilyNotPerPort(t *testing.T) {
	var mu sync.Mutex
	tried := 0
	Register(Checker{Services: []string{"groma-test-fam", "groma-test-fam-alias"}, Check: func(_ context.Context, _ string, _ int, pairs []Pair) (*Hit, error) {
		mu.Lock()
		defer mu.Unlock()
		tried += len(pairs)
		return nil, nil
	}})
	pairs := make([]Pair, 0, 8)
	for i := 0; i < 8; i++ {
		pairs = append(pairs, Pair{User: "u", Password: strconv.Itoa(i)})
	}
	DefaultPairs["groma-test-fam"] = pairs
	DefaultPairs["groma-test-fam-alias"] = pairs
	t.Cleanup(func() {
		delete(DefaultPairs, "groma-test-fam")
		delete(DefaultPairs, "groma-test-fam-alias")
		registryMu.Lock()
		delete(registry, "groma-test-fam")
		delete(registry, "groma-test-fam-alias")
		delete(Checkers, "groma-test-fam")
		delete(Checkers, "groma-test-fam-alias")
		registryMu.Unlock()
	})
	b := NewHostBudget()
	ctx := context.Background()
	if _, err := b.Check(ctx, "groma-test-fam", "h", 22); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Check(ctx, "groma-test-fam-alias", "h", 2222); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Check(ctx, "groma-test-fam", "h", 2200); !errors.Is(err, ErrHostBudgetSpent) {
		t.Errorf("third port: err = %v, want ErrHostBudgetSpent", err)
	}
	if tried != maxPairsPerService {
		t.Errorf("pairs tried on the host = %d, want %d", tried, maxPairsPerService)
	}
}

// serveEach runs handle for every connection to a loopback listener.
func serveEach(t *testing.T, handle func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestVNCBlacklistReasonIsALockout(t *testing.T) {
	reason := "Too many security failures"
	host, port := serveEach(t, func(c net.Conn) {
		c.Write([]byte("RFB 003.008\n"))
		var v [12]byte
		mongoReadFull(c, v[:])
		msg := []byte{0}
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(reason)))
		c.Write(append(msg, reason...))
	})
	_, err := CheckVNC(context.Background(), host, port, DefaultPairs["vnc"])
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("err = %v, want ErrLockoutSuspected", err)
	}
}

func TestLDAPLockedAccountStopsAttempts(t *testing.T) {
	noAttemptDelay(t)
	var log loginLog
	host, port := serveEach(t, func(c net.Conn) {
		buf := make([]byte, 1024)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		dn, _ := fakeLDAPExtractBind(buf[:n])
		log.add(dn)
		rc := berTagLenVal(0x0A, []byte{49})
		diag := berOctetString([]byte("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 775, v3839"))
		br := berTagLenVal(0x61, append(append(rc, berOctetString(nil)...), diag...))
		c.Write(berSequence(append(ldapBERInt(1), br...)))
	})
	_, err := CheckLDAP(context.Background(), host, port, DefaultPairs["ldap"])
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("err = %v, want ErrLockoutSuspected", err)
	}
	// The negative control's reply counts once; the first real account's
	// lockout reply stops the check.
	if n := len(log.list()); n > 2 {
		t.Errorf("binds = %d, want at most 2", n)
	}
}
