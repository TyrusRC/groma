package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/netutil"
)

// ProbeTarget is one open TCP port a probe check may be run against, with
// the service name discovery identified on it ("" = unknown).
type ProbeTarget struct {
	Port    int
	Service string
}

// ProbeTargetsFromPorts builds the probe targets for a host from its port
// results (open TCP ports only) and the service name identified per port.
func ProbeTargetsFromPorts(results []discovery.PortResult, serviceByPort map[int]string) []ProbeTarget {
	out := make([]ProbeTarget, 0, len(results))
	seen := make(map[int]bool, len(results))
	for _, r := range results {
		if !r.Open || seen[r.Port] {
			continue
		}
		seen[r.Port] = true
		svc := serviceByPort[r.Port]
		if svc == "" {
			svc = discovery.FingerprintByPort(r.Port)
		}
		out = append(out, ProbeTarget{Port: r.Port, Service: strings.ToLower(svc)})
	}
	return out
}

// dialFunc opens a TCP connection. Production uses discovery.DialTCP, which
// waits on the scan-wide rate limiter and holds a concurrency-gate slot
// until the connection is closed (see discovery.WithPacing).
type dialFunc func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)

var probeDial dialFunc = discovery.DialTCP

// HasProbeChecks reports whether any check in list is an active probe check.
func HasProbeChecks(list []*Check) bool {
	for _, c := range list {
		if c.Probe != nil {
			return true
		}
	}
	return false
}

// RunProbes runs every probe check in list against the matching targets
// of host and returns a finding for each (check, port) whose response
// satisfies the check's matchers. observations supplies the
// product/version per port for checks that combine a service: selector
// with a probe. Checks without a probe are ignored (Evaluate handles them).
// Probes run one at a time per host; pacing comes from ctx.
func RunProbes(ctx context.Context, host string, targets []ProbeTarget, observations []Observation, list []*Check) []*core.Finding {
	if !validProbeHost(host) {
		return nil
	}
	obsByPort := make(map[int][]Observation, len(observations))
	for _, o := range observations {
		if o.Protocol == "" || o.Protocol == "tcp" {
			obsByPort[o.Port] = append(obsByPort[o.Port], o)
		}
	}
	var out []*core.Finding
	for _, c := range list {
		if c.Probe == nil {
			continue
		}
		for _, t := range targets {
			if ctx.Err() != nil {
				return out
			}
			obs, ok := c.probeApplies(t, obsByPort[t.Port])
			if !ok {
				continue
			}
			if f := c.runProbe(ctx, host, t, obs); f != nil {
				out = append(out, f)
			}
		}
	}
	return out
}

// probeApplies decides whether c probes target t, returning the matching
// observation (if the check has a service selector) for the finding.
func (c *Check) probeApplies(t ProbeTarget, portObs []Observation) (Observation, bool) {
	p := c.Probe
	listed := len(p.Ports) > 0 || len(p.Services) > 0
	if listed && !p.selects(t) {
		return Observation{}, false
	}
	if c.Service.Product == "" && c.Service.CPE == "" {
		return Observation{}, listed
	}
	for _, o := range portObs {
		if c.matchPassive(o).Matched {
			return o, true
		}
	}
	return Observation{}, false
}

func (p *Probe) selects(t ProbeTarget) bool {
	for _, port := range p.Ports {
		if port == t.Port {
			return true
		}
	}
	if t.Service == "" {
		return false
	}
	for _, s := range p.Services {
		if s == t.Service {
			return true
		}
	}
	return false
}

// validProbeHost refuses a host that could inject into a templated
// payload (CR/LF in a Host header) or is empty.
func validProbeHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= ' ' || host[i] == 0x7f || host[i] == '{' || host[i] == '}' {
			return false
		}
	}
	return true
}

func (p *Probe) renderPayload(host string, port int) []byte {
	if p.SendHex != "" || len(p.payload) == 0 {
		return p.payload
	}
	portStr := strconv.Itoa(port)
	r := strings.NewReplacer(
		"{{Hostname}}", net.JoinHostPort(host, portStr),
		"{{Host}}", host,
		"{{Port}}", portStr,
	)
	return []byte(r.Replace(string(p.payload)))
}

func (c *Check) runProbe(ctx context.Context, host string, t ProbeTarget, obs Observation) *core.Finding {
	resp, err := c.Probe.exchange(ctx, host, t.Port)
	if err != nil || len(resp) == 0 {
		// An unreachable or silent service is "not shown vulnerable", never
		// a finding.
		return nil
	}
	ok, hits := c.Probe.matchResponse(resp)
	if !ok {
		return nil
	}
	f := core.NewFinding(c.ID, c.Info.Severity)
	f.Tool = "groma"
	f.Title = c.Info.Name
	f.Description = c.Info.Description
	f.Host, f.Port, f.Protocol = host, t.Port, "tcp"
	f.Service = t.Service
	f.Product, f.Version = obs.Product, obs.Version
	f.Remediation = c.Info.Remediation
	f.References = c.Info.Reference
	if c.Info.Classification.CWEID != "" {
		f.CWE = []string{c.Info.Classification.CWEID}
	}
	f.CVSS = c.Info.Classification.CVSSScore
	f.CVSSVector = c.Info.Classification.CVSSMetrics
	f.Evidence = probeEvidence(t.Port, c.Probe.TLS, hits, resp)
	return f
}

// probeEvidence describes the match without echoing the whole response
// (which may hold configuration or secrets): what matched, and the first
// response line.
func probeEvidence(port int, useTLS bool, hits []string, resp []byte) string {
	transport := "tcp"
	if useTLS {
		transport = "tls"
	}
	first := resp
	if i := bytes.IndexAny(first, "\r\n"); i >= 0 {
		first = first[:i]
	}
	return fmt.Sprintf("Read-only probe to port %d/%s matched (%s); response begins: %q",
		port, transport, netutil.SanitizeText(strings.Join(hits, ", "), 200), netutil.SanitizeText(string(first), 120))
}

// exchange performs the bounded request/response with the target.
func (p *Probe) exchange(ctx context.Context, host string, port int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := probeDial(ctx, addr, p.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Close on cancellation so a blocked read returns promptly.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var rw io.ReadWriter = conn
	if p.TLS {
		cfg := &tls.Config{
			// Inspection probe: groma reads what the service serves and
			// never trusts it, so the certificate is not verified.
			InsecureSkipVerify: true, //nolint:gosec // see above
		}
		if net.ParseIP(host) == nil {
			cfg.ServerName = host
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		rw = tc
	}
	if payload := p.renderPayload(host, port); len(payload) > 0 {
		if _, err := rw.Write(payload); err != nil {
			return nil, err
		}
	}
	return readBounded(rw, p.ReadBytes, []byte(p.ReadUntil))
}

// readBounded reads at most limit bytes, stopping early at EOF, at the
// deadline, or once until has been seen. Data read before an error is
// returned without the error: a timeout after a complete reply is normal.
func readBounded(r io.Reader, limit int, until []byte) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 4096))
	chunk := make([]byte, 4096)
	for len(buf) < limit {
		n, err := r.Read(chunk[:min(len(chunk), limit-len(buf))])
		buf = append(buf, chunk[:n]...)
		if len(until) > 0 && bytes.Contains(buf, until) {
			return buf, nil
		}
		if err != nil {
			if len(buf) > 0 || errors.Is(err, io.EOF) {
				return buf, nil
			}
			return nil, err
		}
	}
	return buf, nil
}
