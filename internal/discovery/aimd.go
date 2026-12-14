package discovery

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
)

// Outcome classifies one probe's result for the adaptive rate controller.
type Outcome int

const (
	// OutcomeAnswered is an open port (or any reply proving the path
	// delivered the probe and its answer).
	OutcomeAnswered Outcome = iota
	// OutcomeReset is a RST / refused connect: the port is closed.
	OutcomeReset
	// OutcomeTimeout is silence: a filtered port, or a lost probe.
	OutcomeTimeout
	// OutcomeRecovered is a retry that got an answer where an earlier attempt
	// timed out: direct evidence of packet loss.
	OutcomeRecovered
	// OutcomeLocalPressure is a failure of our own resources (too many open
	// files, send buffer full, no local ports): the scanner itself is going
	// too fast, independent of the target.
	OutcomeLocalPressure
)

// AIMDConfig tunes the additive-increase / multiplicative-decrease rate
// controller. Rates are probes (new connections or SYN packets) per second.
type AIMDConfig struct {
	Initial  float64       // starting rate
	Min      float64       // floor: never slower than this
	Max      float64       // ceiling: never faster than this
	Step     float64       // additive increase per quiet evaluation window
	Decrease float64       // multiplicative cut factor, in (0,1)
	Interval time.Duration // minimum evaluation window, and the cool-down between cuts
	// MinSamples is the fewest outcomes an evaluation window needs; a window
	// stays open until it has this many, so a slow scan is not judged on noise.
	MinSamples int
	// Warmup delays the timeout/reset baseline: a connect scan learns of a
	// timeout only a dial timeout after the probe, while resets come back at
	// once, so the first seconds over-represent answers and would make the
	// first timeouts look like a spike.
	Warmup time.Duration
}

// Controller limits. The floor keeps a host that rate-limits us progressing
// (an incomplete scan is then flagged, never silent); the ceilings match the
// raw SYN sender's historical default and leave connect scans bounded by the
// concurrency gate as before.
const (
	aimdMinRate        = 50
	aimdMaxRateSYN     = defaultSYNRateCeiling
	aimdMaxRateConnect = 100000
	aimdInterval       = 250 * time.Millisecond
	aimdMinSamples     = 64
	aimdDecrease       = 0.5
	// A window whose timeout (or reset) share rises this far above the
	// running baseline, and past aimdSpikeFloor, is a spike: the path or a
	// defence started dropping/resetting us, not a host that always filters.
	aimdSpikeDelta = 0.35
	aimdSpikeFloor = 0.5
	// Retries answering after a timeout: proven loss once they are this
	// share of a window (and at least aimdLossMinCount of them).
	aimdLossRatio    = 0.05
	aimdLossMinCount = 3
	// Baseline smoothing: a persistent new regime becomes the baseline in a
	// few windows, so a host that filters its high ports is not throttled
	// to the floor for the rest of the sweep.
	aimdBaselineAlpha = 0.25
)

// defaultSYNRateCeiling is the raw sender's ceiling; equal to the static
// default used when no limiter is configured.
const defaultSYNRateCeiling = 20000

// DefaultAIMDConfig derives a controller configuration from the scan's
// concurrency budget and a measured round-trip time (0 = unknown). The
// starting rate is what the concurrency budget can sustain at that RTT,
// clamped to the floor and ceiling.
func DefaultAIMDConfig(concurrency int, rtt time.Duration, syn bool) AIMDConfig {
	maxRate := float64(aimdMaxRateConnect)
	if syn {
		maxRate = aimdMaxRateSYN
	}
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	eff := rtt
	switch {
	case eff <= 0:
		eff = 100 * time.Millisecond // unknown: assume a WAN path
	case eff < 5*time.Millisecond:
		eff = 5 * time.Millisecond
	}
	initial := float64(concurrency) / eff.Seconds()
	initial = clampRate(initial, aimdMinRate, maxRate)
	// A connect scan's first timeouts arrive one dial timeout after its
	// first probes: keep them out of the baseline.
	warmup := DialTimeoutForRTT(rtt) + aimdInterval
	if syn {
		warmup = 0 // SYN outcomes are reported per settled round
	}
	return AIMDConfig{
		Warmup:     warmup,
		Initial:    initial,
		Min:        aimdMinRate,
		Max:        maxRate,
		Step:       maxRate / 50,
		Decrease:   aimdDecrease,
		Interval:   aimdInterval,
		MinSamples: aimdMinSamples,
	}
}

func clampRate(r, lo, hi float64) float64 {
	if r < lo {
		return lo
	}
	if r > hi {
		return hi
	}
	return r
}

// RateEvent is one rate decision the controller made: a cut (with the
// observation that caused it) or a recovery back to the ceiling.
type RateEvent struct {
	At     time.Time
	Target string // host the decision applies to; "" for the scan-wide limit
	Cut    bool
	From   float64
	To     float64
	Reason string
}

func (e RateEvent) String() string {
	scope := "scan-wide"
	if e.Target != "" {
		scope = e.Target
	}
	verb := "raised"
	if e.Cut {
		verb = "cut"
	}
	return fmt.Sprintf("rate %s for %s: %.0f -> %.0f/s (%s)", verb, scope, e.From, e.To, e.Reason)
}

// aimd is the pure controller state: no clock, no locking. Callers pass the
// observation time and serialise access.
type aimd struct {
	cfg  AIMDConfig
	rate float64
	// targetSignals: react to the target's behaviour (timeouts, resets,
	// loss). The scan-wide controller only reacts to local pressure, so one
	// lossy host never slows the others.
	targetSignals bool

	born        time.Time
	windowStart time.Time
	answered    int
	resets      int
	timeouts    int
	recovered   int

	haveBase     bool
	baseTimeout  float64
	baseReset    float64
	lastCut      time.Time
	cutOnce      bool
	atCeilingMsg bool // a recovery to the ceiling after a cut was already reported
}

func newAIMD(cfg AIMDConfig, targetSignals bool, now time.Time) *aimd {
	return &aimd{cfg: cfg, rate: clampRate(cfg.Initial, cfg.Min, cfg.Max), targetSignals: targetSignals, born: now, windowStart: now}
}

// observe records one outcome and, when a window closes or local pressure
// is reported, adjusts the rate. It returns the event when the rate was cut,
// or when it climbed back to the ceiling after an earlier cut.
func (a *aimd) observe(now time.Time, o Outcome) (RateEvent, bool) {
	switch o {
	case OutcomeAnswered:
		a.answered++
	case OutcomeReset:
		a.resets++
	case OutcomeTimeout:
		a.timeouts++
	case OutcomeRecovered:
		a.recovered++
		a.answered++
	case OutcomeLocalPressure:
		// Local exhaustion is unambiguous and urgent: cut at once, but at most
		// once per interval so a burst of EMFILEs is one decision, not ten.
		if a.cutOnce && now.Sub(a.lastCut) < a.cfg.Interval {
			return RateEvent{}, false
		}
		return a.cut(now, "local resource pressure (too many open files or send queue full)"), true
	}

	total := a.answered + a.resets + a.timeouts
	if now.Sub(a.windowStart) < a.cfg.Interval || total < a.cfg.MinSamples {
		return RateEvent{}, false
	}
	tRatio := float64(a.timeouts) / float64(total)
	rRatio := float64(a.resets) / float64(total)
	lossRatio := float64(a.recovered) / float64(total)

	warm := now.Sub(a.born) >= a.cfg.Warmup
	reason := ""
	if a.targetSignals {
		switch {
		case a.recovered >= aimdLossMinCount && lossRatio >= aimdLossRatio:
			reason = fmt.Sprintf("%d retried probe(s) answered after a timeout: packet loss", a.recovered)
		case a.haveBase && tRatio >= aimdSpikeFloor && tRatio-a.baseTimeout >= aimdSpikeDelta:
			reason = fmt.Sprintf("timeouts jumped from %.0f%% to %.0f%%: rate-limited or dropped after a burst", a.baseTimeout*100, tRatio*100)
		case a.haveBase && rRatio >= aimdSpikeFloor && rRatio-a.baseReset >= aimdSpikeDelta:
			reason = fmt.Sprintf("resets jumped from %.0f%% to %.0f%%: uniform RSTs after a burst (rate limit or IDS-like)", a.baseReset*100, rRatio*100)
		}
	}
	if warm {
		a.updateBaseline(tRatio, rRatio)
	}
	a.resetWindow(now)

	if reason != "" {
		return a.cut(now, reason), true
	}
	from := a.rate
	a.rate = clampRate(a.rate+a.cfg.Step, a.cfg.Min, a.cfg.Max)
	if a.cutOnce && a.rate == a.cfg.Max && from < a.cfg.Max && !a.atCeilingMsg {
		a.atCeilingMsg = true
		return RateEvent{At: now, From: from, To: a.rate, Reason: "no loss since the last cut"}, true
	}
	return RateEvent{}, false
}

func (a *aimd) cut(now time.Time, reason string) RateEvent {
	from := a.rate
	a.rate = clampRate(a.rate*a.cfg.Decrease, a.cfg.Min, a.cfg.Max)
	a.lastCut, a.cutOnce, a.atCeilingMsg = now, true, false
	a.resetWindow(now)
	return RateEvent{At: now, Cut: true, From: from, To: a.rate, Reason: reason}
}

func (a *aimd) updateBaseline(tRatio, rRatio float64) {
	if !a.haveBase {
		a.baseTimeout, a.baseReset, a.haveBase = tRatio, rRatio, true
		return
	}
	a.baseTimeout += aimdBaselineAlpha * (tRatio - a.baseTimeout)
	a.baseReset += aimdBaselineAlpha * (rRatio - a.baseReset)
}

func (a *aimd) resetWindow(now time.Time) {
	a.windowStart = now
	a.answered, a.resets, a.timeouts, a.recovered = 0, 0, 0, 0
}

// IsLocalPressure reports whether a dial or send error is our own resource
// exhaustion (file descriptors, socket buffers, local ports) rather than an
// answer from the target.
func IsLocalPressure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "too many open files") || strings.Contains(msg, "no buffer space")
}

// IsUnreachable reports whether a dial error is an ICMP-style "no route to
// host / network unreachable" answer: the path, not the port, refused.
func IsUnreachable(err error) bool {
	return errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}

// outcomeOf maps a port result to a controller outcome. ok is false for a
// result that says nothing about pacing (the context ended first, or a DNS
// error).
func outcomeOf(r PortResult, retry bool) (Outcome, bool) {
	switch {
	case !r.Checked:
		if IsLocalPressure(r.Err) {
			return OutcomeLocalPressure, true
		}
		return 0, false
	case r.Filtered:
		return OutcomeTimeout, true
	case retry:
		return OutcomeRecovered, true
	case r.Open:
		return OutcomeAnswered, true
	default:
		return OutcomeReset, true
	}
}
