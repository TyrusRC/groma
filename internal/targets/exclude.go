package targets

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Exclusion is a parsed --exclude list: addresses, blocks and ranges of any
// size, and host names. A nil Exclusion excludes nothing.
type Exclusion struct {
	specs  []string
	ranges []addrRange
	names  map[string]bool
}

type addrRange struct{ lo, hi netip.Addr }

// hostNameRe accepts a DNS host name with at least one letter, so a mistyped
// address ("10.0.0", "10.0.0.*") is an error instead of a name that excludes
// nothing.
var hostNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]*[A-Za-z][A-Za-z0-9_.-]*$`)

// ParseExclusion parses exclusion specs, in the same forms Expand accepts. A
// host name excludes that name and every address lookup returns for it. Any
// entry it cannot honour is an error: a typo must not put a host the operator
// wanted left alone back in the scan.
func ParseExclusion(specs []string, lookup func(host string) ([]netip.Addr, error)) (*Exclusion, error) {
	e := &Exclusion{names: map[string]bool{}}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			return nil, fmt.Errorf("empty --exclude entry")
		}
		e.specs = append(e.specs, spec)
		if strings.Contains(spec, "://") {
			host, err := hostFromURL(spec)
			if err != nil {
				return nil, err
			}
			spec = host
		}
		switch {
		case strings.Contains(spec, "/"):
			p, err := netip.ParsePrefix(spec)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", spec, err)
			}
			if p.Addr().Is4In6() {
				return nil, fmt.Errorf("invalid CIDR %q: write IPv4-mapped blocks as IPv4", spec)
			}
			e.ranges = append(e.ranges, addrRange{p.Masked().Addr(), lastAddr(p)})
		case isRange(spec):
			lo, hi, err := parseRange(spec)
			if err != nil {
				return nil, err
			}
			e.ranges = append(e.ranges, addrRange{lo, hi})
		default:
			host, err := hostSpec(spec)
			if err != nil {
				return nil, err
			}
			if a, err := netip.ParseAddr(host); err == nil {
				a = a.WithZone("")
				e.ranges = append(e.ranges, addrRange{a, a})
				continue
			}
			if !hostNameRe.MatchString(host) {
				return nil, fmt.Errorf("invalid entry %q: not an IP address, CIDR block, range or host name", spec)
			}
			addrs, err := lookup(host)
			if err != nil {
				return nil, fmt.Errorf("cannot resolve %q, so its addresses cannot be excluded (give the IP address instead): %w", spec, err)
			}
			e.names[canonicalName(host)] = true
			for _, a := range addrs {
				a = a.Unmap().WithZone("")
				e.ranges = append(e.ranges, addrRange{a, a})
			}
		}
	}
	return e, nil
}

// Specs returns the entries as given.
func (e *Exclusion) Specs() []string {
	if e == nil {
		return nil
	}
	return e.specs
}

// ContainsAddr reports whether a is excluded.
func (e *Exclusion) ContainsAddr(a netip.Addr) bool {
	if e == nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, r := range e.ranges {
		if a.BitLen() == r.lo.BitLen() && r.lo.Compare(a) <= 0 && a.Compare(r.hi) <= 0 {
			return true
		}
	}
	return false
}

// ContainsHost reports whether an Expand result is excluded: an address in the
// list, or a host name given in it. It resolves nothing.
func (e *Exclusion) ContainsHost(host string) bool {
	if e == nil {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return e.ContainsAddr(a)
	}
	return e.names[canonicalName(host)]
}

func canonicalName(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

// lastAddr is the highest address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
