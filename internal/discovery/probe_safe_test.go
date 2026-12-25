package discovery

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingServer accepts connections, never speaks, records what each
// client sends within a short window, then closes.
func recordingServer(t *testing.T) (port int, received func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var all strings.Builder
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				mu.Lock()
				all.Write(buf[:n])
				all.WriteByte('|')
				mu.Unlock()
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return all.String()
	}
}

func TestWithoutClientFirstProbesSendsNoProtocolHello(t *testing.T) {
	if !ClientFirstProbesAllowed(context.Background()) {
		t.Fatal("client-first probes are allowed by default")
	}
	ctx := WithoutClientFirstProbes(context.Background())
	if ClientFirstProbesAllowed(ctx) {
		t.Fatal("the safe context must disallow client-first probes")
	}

	// Control: without the switch a silent port gets the client-first probes.
	port, received := recordingServer(t)
	ProbeResultsSkipping(context.Background(), "127.0.0.1", []PortResult{{Port: port, Open: true, Checked: true}}, nil)
	if got := received(); !strings.Contains(got, "INFO server") {
		t.Fatalf("control run should have sent the Redis INFO probe, server saw %q", got)
	}

	port, received = recordingServer(t)
	ProbeResultsSkipping(ctx, "127.0.0.1", []PortResult{{Port: port, Open: true, Checked: true}}, nil)
	got := received()
	for _, hello := range []string{"INFO server", "version\r\n", "srvr", "AMQP"} {
		if strings.Contains(got, hello) {
			t.Errorf("safe probing sent the client-first payload %q (server saw %q)", hello, got)
		}
	}
	if !strings.Contains(got, "GET ") {
		t.Errorf("safe probing still identifies web services with an HTTP GET, server saw %q", got)
	}
}

// Under --safe none of the client-first identification probes may run, even
// on their well-known ports.
func TestSafeContextSkipsEveryPortProbe(t *testing.T) {
	ctx := WithoutClientFirstProbes(context.Background())
	for _, pp := range portProbes {
		port, received := recordingServer(t)
		// The reply window is what the recorder sees; only the address differs.
		probePort(ctx, "127.0.0.1", &PortResult{Port: port, Open: true, Checked: true})
		if strings.Contains(received(), string(pp.payload)) {
			t.Errorf("safe probing sent the payload of the probe for port %d", pp.port)
		}
	}
}
