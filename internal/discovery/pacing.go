package discovery

import (
	"context"
	"net"
	"sync"
	"time"
)

// pacing is the scan-wide budget that every post-discovery connection or
// packet must also respect: the --rate limiter (new connections per second)
// and the shared concurrency gate. It rides on the context so the probes,
// TLS/SSH hygiene checks and legacy-protocol checks are paced without each
// call site having to thread the two values through by hand.
type pacing struct {
	limiter *RateLimiter
	gate    chan struct{}
}

type pacingKey struct{}

// WithPacing returns a context whose discovery probes (service probes, UDP
// probes, TLS/SSH inspection and anything dialing through DialTCP) wait on
// limiter before each new connection or packet and hold a gate slot while
// it is open. Either may be nil (unlimited).
func WithPacing(ctx context.Context, limiter *RateLimiter, gate chan struct{}) context.Context {
	if limiter == nil && gate == nil {
		return ctx
	}
	return context.WithValue(ctx, pacingKey{}, pacing{limiter: limiter, gate: gate})
}

func pacingFrom(ctx context.Context) pacing {
	p, _ := ctx.Value(pacingKey{}).(pacing)
	return p
}

// acquirePacing waits for a rate token (host's share of it on an adaptive
// limiter), then a gate slot. The returned release frees the slot; it is
// safe to call more than once.
func acquirePacing(ctx context.Context, host string) (release func(), err error) {
	p := pacingFrom(ctx)
	if err := p.limiter.WaitHost(ctx, host); err != nil {
		return nil, err
	}
	if p.gate == nil {
		return func() {}, nil
	}
	select {
	case p.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() { once.Do(func() { <-p.gate }) }, nil
}

// DialTCP dials addr under the pacing carried by ctx (see WithPacing) with
// the given connect timeout. The gate slot, if any, is held until the
// returned connection is closed.
func DialTCP(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	release, err := acquirePacing(ctx, hostKey(addr))
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		release()
		return nil, err
	}
	return &pacedConn{Conn: conn, release: release}, nil
}

// pacedConn frees its gate slot when closed.
type pacedConn struct {
	net.Conn
	release func()
}

func (c *pacedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
