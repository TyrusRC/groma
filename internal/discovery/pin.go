package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Pin is a target's addresses, resolved once for the whole scan of that
// host: at most one per family. Every connection and packet the scan sends
// to the target goes to Addr, so a name whose DNS answer changes mid-scan
// (round robin, or DNS rebinding toward another host) cannot split one
// host's results across machines. The name stays the report label, the TLS
// server name and the HTTP Host header.
type Pin struct {
	// Name is the target as given (a host name, or an IP literal).
	Name string
	V4   netip.Addr
	V6   netip.Addr
}

// Addr is the scan address: the IPv4 address when the name has one (the
// SYN scanner is IPv4-only, so every phase uses the same address), else the
// IPv6 one. Invalid when the pin is empty.
func (p Pin) Addr() netip.Addr {
	if p.V4.IsValid() {
		return p.V4
	}
	return p.V6
}

// IsValid reports whether the pin holds an address.
func (p Pin) IsValid() bool { return p.Addr().IsValid() }

// resolveNetIP is the lookup ResolvePin uses (a var for tests).
var resolveNetIP = net.DefaultResolver.LookupNetIP

// ResolvePin resolves host once and keeps the first address of each family
// (IPv4-mapped IPv6 answers, as /etc/hosts can give, count as IPv4). An IP
// literal is pinned to itself (any IPv6 zone is kept for the dial).
func ResolvePin(ctx context.Context, host string) (Pin, error) {
	pin := Pin{Name: host}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		pin.add(a)
		return pin, nil
	}
	ips, err := resolveNetIP(ctx, "ip", host)
	if err != nil {
		return Pin{}, err
	}
	for _, a := range ips {
		pin.add(a)
	}
	if !pin.IsValid() {
		return Pin{}, fmt.Errorf("%s: no address", host)
	}
	return pin, nil
}

func (p *Pin) add(a netip.Addr) {
	a = a.Unmap()
	switch {
	case a.Is4() && !p.V4.IsValid():
		p.V4 = a
	case a.Is6() && !p.V6.IsValid():
		p.V6 = a
	}
}

type pinKey struct{}

// WithPin returns a context whose dials to pin.Name (DialTCP, DialUDP, the
// sweep, the SYN scanner, UDP and liveness probes) connect to pin.Addr()
// instead of resolving the name again. Dials to any other host are not
// changed. An invalid pin leaves ctx as it is.
func WithPin(ctx context.Context, pin Pin) context.Context {
	if !pin.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, pinKey{}, pin)
}

// PinFrom returns the pin carried by ctx, if any.
func PinFrom(ctx context.Context) (Pin, bool) {
	p, ok := ctx.Value(pinKey{}).(Pin)
	return p, ok
}

// PinnedAddr is addr with a pinned host name replaced by its pinned address,
// for a dial made outside this package.
func PinnedAddr(ctx context.Context, addr string) string { return pinnedAddr(ctx, addr) }

// pinnedAddr rewrites a host:port whose host is the pinned name to the
// pinned address; anything else is returned unchanged.
func pinnedAddr(ctx context.Context, addr string) string {
	pin, ok := PinFrom(ctx)
	if !ok {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !sameHostName(host, pin.Name) {
		return addr
	}
	return net.JoinHostPort(pin.Addr().String(), port)
}

// sameHostName compares host names as DNS does: case-insensitively and
// ignoring a trailing dot.
func sameHostName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.Trim(a, "[]"), "."), strings.TrimSuffix(strings.Trim(b, "[]"), "."))
}

// PinCache resolves each target once for the whole scan, so liveness
// probes, the sweep, the service probes and the analysis all reach the same
// address. A nil cache resolves on every call.
type PinCache struct {
	// Excluded, if set, names the addresses that must not be contacted: a
	// target that resolves to one fails with ErrExcluded.
	Excluded func(netip.Addr) bool

	mu sync.Mutex
	m  map[string]*pinEntry
}

// ErrExcluded: the target resolved to an excluded address.
var ErrExcluded = errors.New("resolves to an excluded address")

type pinEntry struct {
	once sync.Once
	pin  Pin
	err  error
}

// NewPinCache returns an empty cache.
func NewPinCache() *PinCache { return &PinCache{m: map[string]*pinEntry{}} }

// Resolve returns host's pin, resolving it on first use. Hosts are keyed as
// DNS compares them (case-insensitive, no trailing dot). A lookup cut short
// by ctx is not remembered; any other answer, failure included, is.
func (c *PinCache) Resolve(ctx context.Context, host string) (Pin, error) {
	if c == nil {
		return ResolvePin(ctx, host)
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	c.mu.Lock()
	e := c.m[key]
	if e == nil {
		e = &pinEntry{}
		c.m[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.pin, e.err = ResolvePin(ctx, host) })
	if e.err != nil && ctx.Err() != nil {
		c.mu.Lock()
		if c.m[key] == e {
			delete(c.m, key)
		}
		c.mu.Unlock()
	}
	if e.err != nil {
		return Pin{}, e.err
	}
	for _, a := range []netip.Addr{e.pin.V4, e.pin.V6} {
		if c.Excluded != nil && a.IsValid() && c.Excluded(a) {
			return Pin{}, fmt.Errorf("%s: %w (%s)", host, ErrExcluded, a)
		}
	}
	// The label stays the caller's spelling of the name.
	pin := e.pin
	pin.Name = host
	return pin, nil
}

type pinCacheKey struct{}

// WithPinCache returns ctx carrying the scan's pin cache, for the phases
// that dial many hosts from one context (FilterAlive).
func WithPinCache(ctx context.Context, c *PinCache) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, pinCacheKey{}, c)
}

// PinCacheFrom returns the cache carried by ctx (nil when none: every
// Resolve then looks the name up).
func PinCacheFrom(ctx context.Context) *PinCache {
	c, _ := ctx.Value(pinCacheKey{}).(*PinCache)
	return c
}

// PinHost returns ctx pinned to host: unchanged when ctx already pins host,
// else resolved through the context's cache. The error is the lookup's.
func PinHost(ctx context.Context, host string) (context.Context, Pin, error) {
	if pin, ok := PinFrom(ctx); ok && sameHostName(pin.Name, host) {
		return ctx, pin, nil
	}
	pin, err := PinCacheFrom(ctx).Resolve(ctx, host)
	if err != nil {
		return ctx, Pin{}, err
	}
	return WithPin(ctx, pin), pin, nil
}

// errNoIPv4Pin: the pinned target has no IPv4 address for the SYN scanner.
var errNoIPv4Pin = errors.New("no IPv4 address")
