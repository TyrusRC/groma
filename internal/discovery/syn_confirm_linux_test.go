//go:build linux

package discovery

import (
	"context"
	"testing"
	"time"
)

// A SYN+ACK alone is not an open port (a SYN proxy answers for every port):
// when the budget ends before the confirming handshake, the port is unknown.
func TestConfirmOpenLeavesNoUnconfirmedPortOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sc := &Scanner{DialTimeout: time.Second, Concurrency: 1}
	results := []PortResult{{Port: 1, Open: true, Checked: true}, {Port: 2, Checked: true}, {Port: 3, Open: true, Checked: true}}
	sc.confirmOpen(ctx, "127.0.0.1", results)
	for _, i := range []int{0, 2} {
		if results[i].Open || results[i].Checked {
			t.Errorf("unconfirmed port must be unknown, got %+v", results[i])
		}
	}
	if !results[1].Checked {
		t.Errorf("a refused port keeps its verdict: %+v", results[1])
	}
}
