package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDialTCPHoldsGateSlotUntilClose(t *testing.T) {
	addr, _ := listenFunc(t, func(c net.Conn) { time.Sleep(time.Second) })
	gate := make(chan struct{}, 1)
	ctx := WithPacing(context.Background(), nil, gate)

	c1, err := DialTCP(ctx, addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if c2, err := DialTCP(short, addr, time.Second); err == nil {
		c2.Close()
		t.Fatal("a second dial must wait for the only gate slot")
	}
	c1.Close()
	c1.Close() // closing twice must not free a slot twice
	c3, err := DialTCP(ctx, addr, time.Second)
	if err != nil {
		t.Fatalf("slot should be free after Close: %v", err)
	}
	c3.Close()
	if len(gate) != 0 {
		t.Errorf("gate should be empty, has %d", len(gate))
	}
}

func TestDialTCPWaitsOnRateLimiter(t *testing.T) {
	addr, _ := listenFunc(t, func(c net.Conn) {})
	ctx := WithPacing(context.Background(), NewRateLimiter(10), nil) // 100ms apart
	start := time.Now()
	for i := 0; i < 3; i++ {
		c, err := DialTCP(ctx, addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if el := time.Since(start); el < 180*time.Millisecond {
		t.Errorf("3 dials at 10/s took %v, want >= ~200ms", el)
	}
}

func TestProbeUDPRespectsContextLimiter(t *testing.T) {
	// 11 UDP probes at 20/s take at least ~0.5s even against an
	// unroutable host, proving every probe waited for a token.
	ctx := WithPacing(context.Background(), NewRateLimiter(20), nil)
	start := time.Now()
	_ = ProbeUDP(ctx, "192.0.2.1", 10*time.Millisecond, nil)
	if el := time.Since(start); el < 400*time.Millisecond {
		t.Errorf("UDP probes were not paced: %v", el)
	}
}
