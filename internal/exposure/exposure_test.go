package exposure

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const lo = "127.0.0.1"

func init() { udpWait = 300 * time.Millisecond }

// serve runs handle on every connection to a local listener.
func serve(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", lo+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// answer reads one request and writes reply.
func answer(reply []byte) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 4096)
		if _, err := c.Read(buf); err == nil {
			_, _ = c.Write(reply)
		}
	}
}

func serveUDP(t *testing.T, reply func(req []byte) []byte) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", lo+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := reply(buf[:n]); r != nil {
				_, _ = pc.WriteTo(r, addr)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func words(w ...uint32) []byte {
	var b []byte
	for _, v := range w {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func xdrString(s string) []byte {
	b := append(words(uint32(len(s))), s...)
	return append(b, make([]byte, (4-len(s)%4)%4)...)
}

// rpcServer answers one call with the given accept status and result.
func rpcServer(t *testing.T, stat uint32, result []byte) int {
	return serve(t, func(c net.Conn) {
		req := make([]byte, 44)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		body := append(words(binary.BigEndian.Uint32(req[4:]), 1, 0, 0, 0, stat), result...)
		_, _ = c.Write(append(words(0x80000000|uint32(len(body))), body...))
	})
}

func TestPortmapDumpAndExports(t *testing.T) {
	ctx := context.Background()
	dump, err := PortmapDump(ctx, lo, rpcServer(t, 0, words(1, progMount, 1, 6, 700, 1, progMount, 3, 6, 701, 1, progMount, 3, 17, 702, 0)))
	if err != nil || len(dump) != 3 {
		t.Fatalf("dump = %v, %v", dump, err)
	}
	if port, vers, ok := MountPort(dump); port != 701 || vers != 3 || !ok {
		t.Errorf("mount port = %d v%d %v", port, vers, ok)
	}

	list := slices.Concat(words(1), xdrString("/srv/a"), words(0),
		words(1), xdrString("/srv/b"), words(1), xdrString("10.0.0.0/8"), words(0), words(0))
	exports, err := MountExports(ctx, lo, rpcServer(t, 0, list), 3)
	if err != nil || len(exports) != 2 || !exports[0].WorldReadable() || exports[1].WorldReadable() {
		t.Fatalf("exports = %+v, %v", exports, err)
	}
}

func TestRPCRefusalAndHostileReplies(t *testing.T) {
	ctx := context.Background()
	if d, err := PortmapDump(ctx, lo, rpcServer(t, 1, nil)); d != nil || err != nil {
		t.Errorf("PROG_UNAVAIL = %v, %v, want a clean refusal", d, err)
	}
	for name, port := range map[string]int{
		"system error":   rpcServer(t, 5, nil),
		"truncated list": rpcServer(t, 0, words(1, progMount)),
		"huge fragment":  serve(t, answer(words(0xffffffff))),
		"silent close":   serve(t, answer(nil)),
		"long string":    rpcServer(t, 0, words(1, 0xfffffff0)),
	} {
		var err error
		if name == "long string" {
			_, err = MountExports(ctx, lo, port, 3)
		} else {
			_, err = PortmapDump(ctx, lo, port)
		}
		if err == nil {
			t.Errorf("%s: want an error (coverage gap)", name)
		}
	}
}

// dnsReply builds a response to query with the given header bits and answers.
func TestRPCListsPastTheCapAreAGap(t *testing.T) {
	ctx := context.Background()
	list := func(n int, entry []byte) []byte {
		var b []byte
		for range n {
			b = append(append(b, words(1)...), entry...)
		}
		return append(b, words(0)...)
	}

	dump, err := PortmapDump(ctx, lo, rpcServer(t, 0, list(maxRPCList+1, words(progMount, 3, 6, 701))))
	if len(dump) != maxRPCList || !errors.Is(err, ErrInconclusive) {
		t.Errorf("dump: %d entries, err=%v", len(dump), err)
	}
	export := append(xdrString("/srv"), words(0)...)
	exports, err := MountExports(ctx, lo, rpcServer(t, 0, list(maxRPCList+1, export)), 3)
	if len(exports) != maxRPCList || !errors.Is(err, ErrInconclusive) {
		t.Errorf("exports: %d entries, err=%v", len(exports), err)
	}
	crowded := append(xdrString("/srv"), list(maxRPCList+1, xdrString("h"))...)
	if _, err := MountExports(ctx, lo, rpcServer(t, 0, list(1, crowded)), 3); !errors.Is(err, ErrInconclusive) {
		t.Errorf("groups: err=%v", err)
	}
}

func dnsReply(query []byte, h dnsmessage.Header, answers ...dnsmessage.Resource) []byte {
	var q dnsmessage.Message
	if q.Unpack(query) != nil {
		return nil
	}
	h.ID, h.Response = q.ID, true
	out, err := (&dnsmessage.Message{Header: h, Questions: q.Questions, Answers: answers}).Pack()
	if err != nil {
		return nil
	}
	return out
}

func record(body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Class: dnsmessage.ClassINET}, Body: body}
}

func TestRecursion(t *testing.T) {
	a := record(&dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
	cases := []struct {
		name    string
		h       dnsmessage.Header
		answers []dnsmessage.Resource
		open    bool
		gap     bool
	}{
		{"recursive", dnsmessage.Header{RecursionAvailable: true}, []dnsmessage.Resource{a}, true, false},
		{"no recursion", dnsmessage.Header{}, []dnsmessage.Resource{a}, false, false},
		{"refused", dnsmessage.Header{RecursionAvailable: true, RCode: dnsmessage.RCodeRefused}, nil, false, false},
		{"authoritative", dnsmessage.Header{RecursionAvailable: true, Authoritative: true}, []dnsmessage.Resource{a}, false, false},
		{"servfail", dnsmessage.Header{RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}, nil, false, true},
	}
	for _, c := range cases {
		port := serveUDP(t, func(q []byte) []byte { return dnsReply(q, c.h, c.answers...) })
		open, err := Recursion(context.Background(), lo, port, "udp")
		if open != c.open || (err != nil) != c.gap {
			t.Errorf("%s: open=%v err=%v", c.name, open, err)
		}
	}
	slip := serveUDP(t, func(q []byte) []byte { return dnsReply(q, dnsmessage.Header{Truncated: true}) })
	if open, err := Recursion(context.Background(), lo, slip, "udp"); open || err == nil {
		t.Errorf("truncated with no TCP listener: open=%v err=%v, want a gap", open, err)
	}
	if _, err := Recursion(context.Background(), lo, serveUDP(t, func([]byte) []byte { return nil }), "udp"); err == nil {
		t.Error("silence must be a coverage gap")
	}
}

func dnsStream(rcode dnsmessage.RCode, answers ...dnsmessage.Resource) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil || n < 2 {
			return
		}
		out := dnsReply(buf[2:n], dnsmessage.Header{RCode: rcode}, answers...)
		_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	}
}

func TestZoneTransfer(t *testing.T) {
	ctx := context.Background()
	soa := record(&dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.com."), MBox: dnsmessage.MustNewName("a.example.com.")})
	a := record(&dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
	n, err := ZoneTransfer(ctx, lo, serve(t, dnsStream(dnsmessage.RCodeSuccess, soa, a, soa)), "example.com")
	if n != 3 || err != nil {
		t.Errorf("open zone: %d, %v", n, err)
	}
	if n, err := ZoneTransfer(ctx, lo, serve(t, dnsStream(dnsmessage.RCodeRefused)), "example.com"); n != 0 || err != nil {
		t.Errorf("refused: %d, %v", n, err)
	}
	if _, err := ZoneTransfer(ctx, lo, serve(t, dnsStream(dnsmessage.RCodeServerFailure)), "example.com"); err == nil {
		t.Error("SERVFAIL must be a coverage gap")
	}
	if _, err := ZoneTransfer(ctx, lo, serve(t, answer(nil)), "example.com"); err == nil {
		t.Error("a closed connection must be a coverage gap")
	}
}

func TestZoneCandidates(t *testing.T) {
	got := ZoneCandidates([]string{" corp.example "}, "db.eu.example.com.", "10.0.0.1", "1.0.0.10.in-addr.arpa.", "localhost")
	want := []string{"corp.example", "db.eu.example.com", "eu.example.com", "example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestMQTTAnonymous(t *testing.T) {
	for code, want := range map[byte]struct{ open, gap bool }{0: {true, false}, 4: {false, false}, 5: {false, false}, 3: {false, true}} {
		open, err := MQTTAnonymous(context.Background(), lo, serve(t, answer([]byte{0x20, 0x02, 0x00, code})), false)
		if open != want.open || (err != nil) != want.gap {
			t.Errorf("CONNACK %d: open=%v err=%v", code, open, err)
		}
	}
}

func ntpControl(flags byte, data string) []byte {
	b := []byte{0x16, flags, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[10:], uint16(len(data)))
	return append(b, data...)
}

func TestNTPReadvar(t *testing.T) {
	ctx := context.Background()
	vars, err := NTPReadvar(ctx, lo, serveUDP(t, func([]byte) []byte {
		return ntpControl(0x82, `version="ntpd 4.2.8p15@1.3728-o Wed Sep 23 (1)", system="Linux/5.4"`)
	}))
	if err != nil || vars == nil || vars.NtpdVersion() != "4.2.8p15" || vars.System != "Linux/5.4" {
		t.Fatalf("vars = %+v, %v", vars, err)
	}
	if vars, err := NTPReadvar(ctx, lo, serveUDP(t, func([]byte) []byte { return ntpControl(0xc2, "") })); vars != nil || err != nil {
		t.Errorf("error response: %+v, %v", vars, err)
	}
	// noquery: control messages dropped, time requests answered.
	quiet := serveUDP(t, func(q []byte) []byte {
		if q[0]&7 == 3 {
			return make([]byte, 48)
		}
		return nil
	})
	if vars, err := NTPReadvar(ctx, lo, quiet); vars != nil || err != nil {
		t.Errorf("noquery: %+v, %v", vars, err)
	}
	if _, err := NTPReadvar(ctx, lo, serveUDP(t, func([]byte) []byte { return nil })); err == nil {
		t.Error("a silent server must be a coverage gap")
	}
}

// rsyncServer records the lines it is sent.
func rsyncServer(t *testing.T, got chan<- string) int {
	return serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
		var in []byte
		buf := make([]byte, 256)
		for strings.Count(string(in), "\n") < 2 {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			in = append(in, buf[:n]...)
		}
		got <- string(in)
		switch strings.Split(string(in), "\n")[1] {
		case "#list":
			_, _ = c.Write([]byte("Welcome\npublic         \tPublic files\nsecret         \tPrivate\n@RSYNCD: EXIT\n"))
		case "public":
			_, _ = c.Write([]byte("@RSYNCD: OK\n"))
		case "secret":
			_, _ = c.Write([]byte("@RSYNCD: AUTHREQD abc\n"))
		}
	})
}

func TestRsync(t *testing.T) {
	ctx := context.Background()
	got := make(chan string, 8)
	port := rsyncServer(t, got)
	modules, err := RsyncModules(ctx, lo, port)
	if err != nil || !slices.Equal(modules, []string{"public", "secret"}) {
		t.Fatalf("modules = %v, %v", modules, err)
	}
	for module, want := range map[string]RsyncAccess{"public": RsyncOpen, "secret": RsyncNeedsAuth} {
		if access, err := RsyncModuleAccess(ctx, lo, port, module); access != want || err != nil {
			t.Errorf("%s: %v, %v", module, access, err)
		}
	}
	for range 3 {
		if in := <-got; strings.Count(in, "\n") != 2 {
			t.Errorf("the client sent more than a greeting and one request: %q", in)
		}
	}
	busy := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n@ERROR: max connections (1) reached -- try again later\n"))
		_, _ = io.Copy(io.Discard, c)
	})
	if _, err := RsyncModules(ctx, lo, busy); !errors.Is(err, ErrInconclusive) {
		t.Errorf("connection limit: %v", err)
	}
	endless := serve(t, func(c net.Conn) {
		for {
			if _, err := c.Write([]byte(strings.Repeat("A", 4096))); err != nil {
				return
			}
		}
	})
	if _, err := RsyncModules(ctx, lo, endless); err == nil {
		t.Error("an endless greeting must be a coverage gap")
	}
}

func TestEtcdAnonymousRead(t *testing.T) {
	cases := []struct {
		status    int
		body      string
		open, gap bool
		keys      int64
	}{
		{200, `{"header":{"revision":"5"},"count":"12"}`, true, false, 12},
		{200, `{"status":"ok"}`, false, false, 0},
		{400, `{"error":"etcdserver: user name is empty"}`, false, false, 0},
		{503, `{"error":"etcdserver: no leader"}`, false, true, 0},
		{429, ``, false, true, 0},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/v3/kv/range" || string(body) != etcdCountAll {
				t.Errorf("unexpected request %s %q", r.URL.Path, body)
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		open, keys, err := EtcdAnonymousRead(context.Background(), lo, srv.Listener.Addr().(*net.TCPAddr).Port)
		if open != c.open || keys != c.keys || (err != nil) != c.gap {
			t.Errorf("HTTP %d: open=%v keys=%d err=%v", c.status, open, keys, err)
		}
		srv.Close()
	}
}
