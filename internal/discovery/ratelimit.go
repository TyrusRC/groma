package discovery

import (
	"context"
	"sync"
	"time"
)

// RateLimiter caps the rate at which new connections are started across a
// scan, spreading them evenly instead of letting them burst. A burst of
// SYNs is what trips a defended host's connections-per-second threshold and
// gets a source IP blocked; evenly spacing them keeps the scan under that
// threshold. It is a plain token bucket with no burst allowance — one token
// becomes available every 1/rate, and Wait blocks for the next one.
//
// A nil *RateLimiter means "unlimited": every method is a no-op on nil, so a
// scan with no rate cap set pays nothing and the callers need no nil checks.
type RateLimiter struct {
	gap time.Duration // minimum spacing between connection starts (1/rate)

	mu   sync.Mutex
	next time.Time // earliest instant the next connection may start

	// adaptive, when set, replaces the fixed gap with an AIMD controller
	// (see NewAdaptiveRateLimiter); nil for a fixed --rate limiter.
	adaptive *adaptiveState
}

// NewRateLimiter returns a limiter that allows at most perSec new connections
// per second, or nil (unlimited) when perSec <= 0 — so the default scan is
// uncapped and full speed.
func NewRateLimiter(perSec int) *RateLimiter {
	if perSec <= 0 {
		return nil
	}
	return &RateLimiter{gap: time.Second / time.Duration(perSec)}
}

// Wait blocks until the next connection is allowed to start, or until ctx is
// cancelled (returning ctx.Err()). It is safe for concurrent use and is a
// no-op returning nil on a nil receiver.
func (rl *RateLimiter) Wait(ctx context.Context) error {
	if rl == nil {
		return nil
	}

	rl.mu.Lock()
	gap := rl.gap
	if rl.adaptive != nil {
		gap = gapFor(rl.adaptive.global.rate)
	}
	at := reserve(&rl.next, gap, time.Now())
	rl.mu.Unlock()
	return sleepUntil(ctx, at)
}

// reserve claims the next slot of a bucket spaced gap apart. Time from before
// now is never credited: an idle limiter must not bank up a burst it then
// releases all at once, which would defeat the point.
func reserve(next *time.Time, gap time.Duration, now time.Time) time.Time {
	if next.Before(now) {
		*next = now
	}
	at := *next
	*next = next.Add(gap)
	return at
}

func sleepUntil(ctx context.Context, at time.Time) error {
	delay := time.Until(at)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
