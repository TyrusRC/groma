package creds

import (
	"context"
	"net"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// dialTCP and dialUDP open every credential-check connection through the
// scan's paced dialer, so the --rate limiter, the adaptive controller and
// the concurrency gate carried by ctx (discovery.WithPacing) bound these
// connections like every other probe, and a known-open port that times out
// or refuses is retried with backoff (discovery.WithResilience). Without
// pacing on ctx they are plain bounded dials.
//
// A paced connection holds a gate slot until it is closed: a checker must
// close one connection before it opens the next.
var (
	dialTCP = discovery.DialTCP
	dialUDP = discovery.DialUDP
)

// dialTCPContext adapts dialTCP to net/http's Transport.DialContext.
func dialTCPContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialTCP(ctx, addr, timeout)
	}
}
