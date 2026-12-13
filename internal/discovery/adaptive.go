package discovery

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

// maxRateEvents bounds the decision log kept for the end-of-scan notes.
const maxRateEvents = 64

// adaptiveState is the AIMD side of an adaptive RateLimiter: one scan-wide
// controller that reacts only to local pressure, and one controller plus
// token bucket per target host that reacts to that host's timeouts, resets
// and loss. A lossy or rate-limiting host is slowed alone; the others keep
// their own pace under the scan-wide ceiling.
type adaptiveState struct {
	cfg    AIMDConfig
	now    func() time.Time
	global *aimd
	hosts  map[string]*hostBucket

	events  []RateEvent
	cuts    int
	onEvent func(RateEvent)
}

type hostBucket struct {
	ctl  *aimd
	next time.Time
}

// NewAdaptiveRateLimiter returns a limiter whose rate is driven by an AIMD
// controller instead of a fixed --rate: it starts at cfg.Initial, climbs
// additively while the scan sees no loss and cuts multiplicatively on local
// resource pressure (scan-wide) or on a host's sudden timeouts, uniform
// resets or proven packet loss (that host only). Callers report outcomes
// through Observe and pace through WaitHost; plain Wait applies the
// scan-wide rate only.
func NewAdaptiveRateLimiter(cfg AIMDConfig) *RateLimiter {
	return newAdaptiveRateLimiter(cfg, time.Now)
}

func newAdaptiveRateLimiter(cfg AIMDConfig, now func() time.Time) *RateLimiter {
	t := now()
	return &RateLimiter{adaptive: &adaptiveState{
		cfg:    cfg,
		now:    now,
		global: newAIMD(cfg, false, t),
		hosts:  map[string]*hostBucket{},
	}}
}

func gapFor(rate float64) time.Duration {
	if rate <= 0 {
		return 0
	}
	return time.Duration(float64(time.Second) / rate)
}

// Adaptive reports whether rl is driven by the AIMD controller.
func (rl *RateLimiter) Adaptive() bool { return rl != nil && rl.adaptive != nil }

// WaitHost is Wait plus, on an adaptive limiter, the per-host share: it
// first waits for host's own bucket (so a throttled host sleeps without
// holding scan-wide capacity), then for the scan-wide one. On a fixed or nil
// limiter it is exactly Wait.
func (rl *RateLimiter) WaitHost(ctx context.Context, host string) error {
	if rl == nil {
		return nil
	}
	if rl.adaptive == nil || host == "" {
		return rl.Wait(ctx)
	}
	rl.mu.Lock()
	b := rl.adaptive.bucket(hostKey(host))
	at := reserve(&b.next, gapFor(b.ctl.rate), time.Now())
	rl.mu.Unlock()
	if err := sleepUntil(ctx, at); err != nil {
		return err
	}
	return rl.Wait(ctx)
}

// Observe feeds one probe outcome for host to the controller. A no-op on a
// nil or fixed-rate limiter.
func (rl *RateLimiter) Observe(host string, o Outcome) {
	if rl == nil || rl.adaptive == nil {
		return
	}
	rl.mu.Lock()
	a := rl.adaptive
	now := a.now()
	var fire []RateEvent
	if ev, ok := a.global.observe(now, o); ok {
		fire = append(fire, a.record(ev))
	}
	if host != "" && o != OutcomeLocalPressure {
		if ev, ok := a.bucket(hostKey(host)).ctl.observe(now, o); ok {
			ev.Target = host
			fire = append(fire, a.record(ev))
		}
	}
	hook := a.onEvent
	rl.mu.Unlock()
	if hook != nil {
		for _, ev := range fire {
			hook(ev)
		}
	}
}

func (a *adaptiveState) bucket(key string) *hostBucket {
	b := a.hosts[key]
	if b == nil {
		b = &hostBucket{ctl: newAIMD(a.cfg, true, a.now())}
		a.hosts[key] = b
	}
	return b
}

func (a *adaptiveState) record(ev RateEvent) RateEvent {
	if ev.Cut {
		a.cuts++
	}
	if len(a.events) < maxRateEvents {
		a.events = append(a.events, ev)
	}
	return ev
}

// SetEventHook registers fn to be called (outside the limiter's lock) for
// every rate decision. Used for -v output.
func (rl *RateLimiter) SetEventHook(fn func(RateEvent)) {
	if rl == nil || rl.adaptive == nil {
		return
	}
	rl.mu.Lock()
	rl.adaptive.onEvent = fn
	rl.mu.Unlock()
}

// RateEvents returns the rate decisions made so far (the first
// maxRateEvents) and the total number of cuts.
func (rl *RateLimiter) RateEvents() ([]RateEvent, int) {
	if rl == nil || rl.adaptive == nil {
		return nil, 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return append([]RateEvent(nil), rl.adaptive.events...), rl.adaptive.cuts
}

// CurrentRate is the scan-wide rate in probes/second (host is ""), or the
// given host's own rate; 0 on a nil or fixed limiter.
func (rl *RateLimiter) CurrentRate(host string) float64 {
	if rl == nil || rl.adaptive == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if host == "" {
		return rl.adaptive.global.rate
	}
	if b := rl.adaptive.hosts[hostKey(host)]; b != nil {
		return b.ctl.rate
	}
	return rl.adaptive.global.cfg.Initial
}

// hostKey normalises a host (or host:port) so every probe to one target
// shares one bucket.
func hostKey(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(host)
}
