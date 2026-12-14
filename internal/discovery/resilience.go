package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

// Defaults for the post-sweep retry policy. A port the sweep has just seen
// open that now times out, refuses or resets is far more likely to be a
// transient block (a connection-rate limit or tarpit tripped by the sweep's
// burst) than a service that went away, so it is worth two more patient
// attempts before the check is given up and reported as a coverage gap.
const (
	defaultKnownOpenRetries = 2
	defaultDarkAfterPorts   = 2
	defaultBackoffJitter    = 0.25
)

var defaultKnownOpenBackoff = []time.Duration{2 * time.Second, 6 * time.Second}

// Resilience is the scan-wide retry policy and per-host health record for
// connections to ports discovery already found open (service probes, TLS/SSH
// inspection, default-credential checks). It rides on the context (see
// WithResilience) so every DialTCP under it shares one view of each host.
//
// A host "goes dark" when dials to DarkAfter distinct known-open ports have
// each failed every attempt with no successful connection in between: the
// target (or a device in front of it) stopped answering this source after
// the sweep. While dark, dials are made once with no retries, so a blocked
// host costs one timeout per check rather than the full backoff schedule;
// any successful connection clears it.
type Resilience struct {
	// Retries is the number of extra attempts after the first failure.
	Retries int
	// Backoff is the wait before each retry; the last entry repeats.
	Backoff []time.Duration
	// Jitter spreads each wait by up to ±Jitter of its length.
	Jitter float64
	// DarkAfter is how many distinct known-open ports must fail every
	// attempt before the host is considered dark.
	DarkAfter int

	sleep func(context.Context, time.Duration) error // tests

	mu    sync.Mutex
	hosts map[string]*hostHealth
}

type hostHealth struct {
	failedPorts map[int]error // since the last successful dial
	dark        bool
	wentDark    bool
	everFailed  map[int]bool
}

// NewResilience returns the default policy: two retries after 2 s and 6 s
// (±25% jitter), and a host declared dark after two known-open ports fail.
func NewResilience() *Resilience {
	return &Resilience{
		Retries:   defaultKnownOpenRetries,
		Backoff:   append([]time.Duration(nil), defaultKnownOpenBackoff...),
		Jitter:    defaultBackoffJitter,
		DarkAfter: defaultDarkAfterPorts,
	}
}

type resilienceKey struct{}

// WithResilience returns a context under which DialTCP treats its target as
// a known-open port (see Resilience). A nil r returns ctx unchanged.
func WithResilience(ctx context.Context, r *Resilience) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, resilienceKey{}, r)
}

func resilienceFrom(ctx context.Context) *Resilience {
	r, _ := ctx.Value(resilienceKey{}).(*Resilience)
	return r
}

// DialError is a dial to a known-open port that failed every attempt.
type DialError struct {
	Attempts int
	// HostDark is set when the host had already gone dark, so no retry
	// was made.
	HostDark bool
	Err      error
}

func (e *DialError) Error() string {
	if e.Attempts <= 1 {
		return e.Err.Error()
	}
	return fmt.Sprintf("%v (after %d attempts)", e.Err, e.Attempts)
}

func (e *DialError) Unwrap() error { return e.Err }

// dial runs once plus up to Retries more times while the failure is
// retryable, observing each outcome on the context's rate limiter.
func (r *Resilience) dial(ctx context.Context, addr string, once func() (net.Conn, error)) (net.Conn, error) {
	host := hostKey(addr)
	port := portOf(addr)
	limiter := pacingFrom(ctx).limiter
	retries := r.Retries
	wasDark := r.isDark(host)
	if wasDark {
		retries = 0
	}
	attempts := 0
	for {
		attempts++
		conn, err := once()
		if err == nil {
			r.succeeded(host)
			if attempts > 1 {
				limiter.Observe(host, OutcomeRecovered)
			} else {
				limiter.Observe(host, OutcomeAnswered)
			}
			return conn, nil
		}
		if ctx.Err() != nil || !retryableDialError(err) {
			return nil, err
		}
		limiter.Observe(host, dialOutcome(err))
		if attempts > retries || (!wasDark && r.isDark(host)) {
			r.failed(host, port, err)
			return nil, &DialError{Attempts: attempts, HostDark: wasDark, Err: err}
		}
		if serr := r.wait(ctx, attempts-1); serr != nil {
			return nil, err
		}
	}
}

// retryableDialError is a timeout, refusal or reset: the answers a
// rate-limiting or tarpitting target gives a port it served moments ago.
func retryableDialError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

func dialOutcome(err error) Outcome {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return OutcomeTimeout
	}
	return OutcomeReset
}

func (r *Resilience) wait(ctx context.Context, retry int) error {
	if len(r.Backoff) == 0 {
		return ctx.Err()
	}
	d := r.Backoff[min(retry, len(r.Backoff)-1)]
	if r.Jitter > 0 {
		d += time.Duration((rand.Float64()*2 - 1) * r.Jitter * float64(d)) //nolint:gosec // scheduling jitter, not a secret
	}
	if r.sleep != nil {
		return r.sleep(ctx, d)
	}
	return sleepUntil(ctx, time.Now().Add(d))
}

func (r *Resilience) health(host string) *hostHealth {
	if r.hosts == nil {
		r.hosts = map[string]*hostHealth{}
	}
	h := r.hosts[host]
	if h == nil {
		h = &hostHealth{failedPorts: map[int]error{}, everFailed: map[int]bool{}}
		r.hosts[host] = h
	}
	return h
}

func (r *Resilience) isDark(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hosts[host]
	return h != nil && h.dark
}

func (r *Resilience) succeeded(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health(host)
	h.dark = false
	clear(h.failedPorts)
}

func (r *Resilience) failed(host string, port int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health(host)
	h.failedPorts[port] = err
	h.everFailed[port] = true
	if len(h.failedPorts) >= max(1, r.DarkAfter) {
		h.dark, h.wentDark = true, true
	}
}

// DarkHost records a host that stopped answering on its known-open ports
// after the sweep.
type DarkHost struct {
	Host string
	// Ports are the known-open ports whose dials failed every attempt.
	Ports []int
	// Recovered is true when a later connection succeeded again.
	Recovered bool
}

// DarkHost reports whether host went dark at any point, and how.
func (r *Resilience) DarkHost(host string) (DarkHost, bool) {
	if r == nil {
		return DarkHost{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hosts[hostKey(host)]
	if h == nil || !h.wentDark {
		return DarkHost{}, false
	}
	d := DarkHost{Host: host, Recovered: !h.dark}
	for p := range h.everFailed {
		d.Ports = append(d.Ports, p)
	}
	sort.Ints(d.Ports)
	return d, true
}

func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// DialTracker counts the dial outcomes made under a context (see
// TrackDials), so a caller whose callee swallows connection errors (the
// service probes, TLS/SSH/SMB inspection) can still tell "nothing to
// report" from "never got a connection".
type DialTracker struct {
	mu      sync.Mutex
	ok      int
	failed  int
	lastErr error
}

type trackerKey struct{}

// TrackDials returns a context whose DialTCP/DialUDP outcomes are counted by
// the returned tracker. Trackers do not nest: only the innermost one counts.
func TrackDials(ctx context.Context) (context.Context, *DialTracker) {
	t := &DialTracker{}
	return context.WithValue(ctx, trackerKey{}, t), t
}

func trackDial(ctx context.Context, err error) {
	t, _ := ctx.Value(trackerKey{}).(*DialTracker)
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err == nil {
		t.ok++
		return
	}
	t.failed++
	t.lastErr = err
}

// Unreachable returns the last dial error when at least one dial was made
// and none succeeded.
func (t *DialTracker) Unreachable() (error, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failed > 0 && t.ok == 0 {
		return t.lastErr, true
	}
	return nil, false
}

// maxReasonRunes bounds a free-text failure reason.
const maxReasonRunes = 120

// FailureReason classifies a connection or check error for a coverage
// report: a short reason ("timeout", "connection refused", ...) and the
// number of dial attempts made (1 when the error carries no count).
func FailureReason(err error) (reason string, attempts int) {
	attempts = 1
	var de *DialError
	if errors.As(err, &de) {
		attempts = de.Attempts
	}
	var netErr net.Error
	switch {
	case err == nil:
		return "", 0
	case errors.Is(err, context.Canceled):
		reason = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "scan time budget exhausted"
	case errors.As(err, &netErr) && netErr.Timeout():
		reason = "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		reason = "connection refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		reason = "connection reset"
	case IsUnreachable(err):
		reason = "host unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		reason = "connection closed by peer"
	default:
		reason = netutil.SanitizeText(err.Error(), maxReasonRunes)
	}
	if de != nil && de.HostDark {
		reason += "; host had stopped answering, not retried"
	}
	return reason, attempts
}
