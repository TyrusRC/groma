package creds

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// redisInfoServer is a Redis fake whose PING reply is pingReply and which
// answers INFO server with a bulk reply carrying redis_version and lines
// that must never reach a report. It records every command it receives
// and counts accepted connections.
type redisInfoServer struct {
	addr     string
	mu       sync.Mutex
	commands []string
	accepted atomic.Int32
}

func newRedisInfoServer(t *testing.T, pingReply string) *redisInfoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &redisInfoServer{addr: ln.Addr().String()}
	info := "# Server\r\nredis_version:7.2.4\r\nos:Linux secret-kernel\r\nexecutable:/srv/secret/redis-server\r\nconfig_file:/etc/secret.conf\r\n"
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					fields := strings.Fields(line)
					if len(fields) == 0 {
						continue
					}
					cmd := strings.ToUpper(fields[0])
					s.mu.Lock()
					s.commands = append(s.commands, cmd)
					s.mu.Unlock()
					switch {
					case cmd == "PING":
						conn.Write([]byte(pingReply + "\r\n"))
					case cmd == "INFO" && pingReply == "+PONG":
						conn.Write([]byte("$" + strconv.Itoa(len(info)) + "\r\n" + info + "\r\n"))
					case cmd == "INFO":
						conn.Write([]byte(pingReply + "\r\n"))
					default:
						conn.Write([]byte("-ERR invalid password\r\n"))
					}
				}
			}()
		}
	}()
	return s
}

func (s *redisInfoServer) hostPort(t *testing.T) (string, int) {
	host, p, _ := net.SplitHostPort(s.addr)
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func (s *redisInfoServer) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func TestCheckRedisNoAuthEvidenceIsVersionOnly(t *testing.T) {
	srv := newRedisInfoServer(t, "+PONG")
	host, port := srv.hostPort(t)
	hit, err := CheckRedis(context.Background(), host, port, DefaultPairs["redis"])
	if err != nil {
		t.Fatal(err)
	}
	if hit == nil || !hit.NoAuth {
		t.Fatalf("an open Redis is a NoAuth hit: %+v", hit)
	}
	if !strings.Contains(hit.Evidence, "+PONG") || !strings.Contains(hit.Evidence, "redis_version:7.2.4") {
		t.Errorf("evidence = %q", hit.Evidence)
	}
	for _, leak := range []string{"secret", "os:", "executable", "config_file"} {
		if strings.Contains(hit.Evidence, leak) {
			t.Errorf("evidence must carry the version line only, found %q in %q", leak, hit.Evidence)
		}
	}
	for _, c := range srv.sent() {
		if c != "PING" && c != "INFO" {
			t.Errorf("only PING and INFO may be sent to an open Redis, sent %s", c)
		}
	}
}

func TestCheckRedisAuthRequiredIsNotNoAuth(t *testing.T) {
	for _, reply := range []string{"-NOAUTH Authentication required.", "-DENIED Redis is running in protected mode"} {
		srv := newRedisInfoServer(t, reply)
		host, port := srv.hostPort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		hit, err := CheckRedis(ctx, host, port, DefaultPairs["redis"][:2])
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", reply, err)
		}
		if hit != nil {
			t.Fatalf("%s: nothing was accepted, got %+v", reply, hit)
		}
		allowed := map[string]bool{"PING": true, "AUTH": true}
		sawAuth := false
		for _, c := range srv.sent() {
			if !allowed[c] {
				t.Errorf("%s: unexpected command %s", reply, c)
			}
			sawAuth = sawAuth || c == "AUTH"
		}
		if !sawAuth {
			t.Errorf("%s: default passwords must still be tried", reply)
		}
	}
}

func TestCheckRedisWithPasswordIsNotNoAuth(t *testing.T) {
	addr := fakeRedisServer(t, "foobared")
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hit, err := CheckRedis(ctx, host, port, DefaultPairs["redis"])
	if err != nil || hit == nil {
		t.Fatalf("hit=%+v err=%v", hit, err)
	}
	if hit.NoAuth {
		t.Error("a default password is not a no-auth finding")
	}
}

func TestCredentialDialsWaitForTheScanGate(t *testing.T) {
	srv := newRedisInfoServer(t, "+PONG")
	host, port := srv.hostPort(t)
	gate := make(chan struct{}, 1)
	gate <- struct{}{} // every slot taken by other connections
	ctx, cancel := context.WithTimeout(discovery.WithPacing(context.Background(), nil, gate), 300*time.Millisecond)
	defer cancel()

	_, err := CheckRedis(ctx, host, port, DefaultPairs["redis"])
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the check must wait for a gate slot, got %v", err)
	}
	if n := srv.accepted.Load(); n != 0 {
		t.Fatalf("no connection may bypass the gate, server saw %d", n)
	}
	<-gate
	if _, err := CheckRedis(discovery.WithPacing(context.Background(), nil, gate), host, port, DefaultPairs["redis"]); err != nil {
		t.Fatal(err)
	}
	if len(gate) != 0 {
		t.Errorf("credential connections must free their gate slots, %d held", len(gate))
	}
}

func TestCredentialDialsAreRateLimited(t *testing.T) {
	// Two connections (stats + negative control) at 5/s are >= 200ms apart.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if strings.HasPrefix(string(buf[:n]), "stats") {
					c.Write([]byte("STAT pid 1\r\nEND\r\n"))
				} else {
					c.Write([]byte("ERROR\r\n"))
				}
			}()
		}
	}()
	host, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	ctx := discovery.WithPacing(context.Background(), discovery.NewRateLimiter(5), nil)
	start := time.Now()
	hit, err := CheckMemcached(ctx, host, port, nil)
	if err != nil || hit == nil || !hit.NoAuth {
		t.Fatalf("hit=%+v err=%v", hit, err)
	}
	if el := time.Since(start); el < 180*time.Millisecond {
		t.Errorf("2 paced connections at 5/s took %v", el)
	}
	if accepted.Load() != 2 {
		t.Errorf("want 2 connections, got %d", accepted.Load())
	}
}

func TestCredentialDialRetriesKnownOpenPort(t *testing.T) {
	// Refused first; the service is listening again by the first retry.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	host, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)

	res := discovery.NewResilience()
	res.Backoff = []time.Duration{50 * time.Millisecond}
	res.Jitter = 0
	var once sync.Once
	go func() {
		time.Sleep(10 * time.Millisecond)
		once.Do(func() {
			l2, err := net.Listen("tcp", addr)
			if err != nil {
				return
			}
			t.Cleanup(func() { l2.Close() })
			go func() {
				for {
					c, err := l2.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						buf := make([]byte, 64)
						c.Read(buf)
						c.Write([]byte("+PONG\r\n"))
					}()
				}
			}()
		})
	}()
	ctx := discovery.WithResilience(context.Background(), res)
	hit, err := CheckRedis(ctx, host, port, nil)
	if err != nil || hit == nil || !hit.NoAuth {
		t.Fatalf("the retry should reach the service: hit=%+v err=%v", hit, err)
	}
}
