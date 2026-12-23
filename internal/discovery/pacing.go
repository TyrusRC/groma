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
//
// Under WithResilience the port is known to be open, so a dial that times
// out, is refused or is reset is retried with backoff (see Resilience), each
// failure is fed to the adaptive rate controller as loss, and the final
// error is a *DialError carrying the attempt count. Every outcome is also
// reported to the innermost DialTracker on ctx, if any.
func DialTCP(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	res := resilienceFrom(ctx)
	if res == nil {
		conn, err := dialTCPOnce(ctx, addr, timeout)
		trackDial(ctx, err)
		return conn, err
	}
	conn, err := res.dial(ctx, addr, func() (net.Conn, error) { return dialTCPOnce(ctx, addr, timeout) })
	trackDial(ctx, err)
	return conn, err
}

// dialTCPOnce is one paced connection attempt.
func dialTCPOnce(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	return dialPaced(ctx, "tcp", addr, timeout)
}

// DialUDP opens a connected UDP socket to addr under the pacing carried by
// ctx: it waits for a rate token and holds a gate slot until the socket is
// closed, so datagram probes (SNMP community checks, device queries) count
// against --rate and --concurrency like TCP connections do. UDP has no
// handshake, so there is nothing to retry.
func DialUDP(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	conn, err := dialPaced(ctx, "udp", addr, timeout)
	trackDial(ctx, err)
	return conn, err
}

// DialSession opens a long-lived TCP connection, such as a credentialed audit
// session, under the pacing carried by ctx: it waits for its turn like every
// other dial, but does not hold a gate slot while it is open, so idle or slow
// sessions cannot starve the probes. It makes a single attempt, to the pinned
// address.
func DialSession(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if err := WaitTurn(ctx, addr); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", pinnedAddr(ctx, addr))
}

// WaitTurn waits until ctx's pacing allows one more connection to addr, for a
// dial made by a library that takes no dialer.
func WaitTurn(ctx context.Context, addr string) error {
	release, err := acquirePacing(ctx, hostKey(addr))
	if err != nil {
		return err
	}
	release()
	return nil
}

func dialPaced(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	release, err := acquirePacing(ctx, hostKey(addr))
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, network, pinnedAddr(ctx, addr))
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
