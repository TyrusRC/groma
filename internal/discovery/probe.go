package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

const (
	probeTimeout    = 5 * time.Second
	probeBannerWait = 2 * time.Second
	probeWorkers    = 20

	// tlsGreetingWait is how long to wait for a server-first greeting after
	// a completed TLS handshake before falling back to an HTTP request.
	tlsGreetingWait = 1500 * time.Millisecond

	// maxProbeLine caps one line of a probe reply, maxProbeHeaderLines the
	// header lines read from an HTTP reply, and maxProbeReadBytes the total
	// read from any one probe connection: a hostile service must not be able
	// to stream an unbounded reply into memory.
	maxProbeLine        = 4096
	maxProbeHeaderLines = 100
	maxProbeReadBytes   = 64 << 10
)

// webTLSPorts are implicit-TLS ports that carry HTTP, where the server never
// speaks first.
var webTLSPorts = map[int]bool{443: true, 2376: true, 6443: true, 8443: true, 9443: true}

// implicitTLSPorts are well-known ports where TLS starts at connect.
var implicitTLSPorts = map[int]bool{
	443: true, 465: true, 636: true, 993: true, 995: true,
	2376: true, 6443: true, 8443: true, 9443: true,
}

// ProbeResults runs active service probes on already-discovered open ports.
// This implements the core nmap technique: connect, optionally send a
// protocol-specific probe, read the response, and match it against known
// service patterns. Enriches PortResults with Banner data and returns
// ServiceInfo for each identified service.
//
// Probe order per port (same priority as nmap):
//  1. NULL probe: connect and wait for a spontaneous banner (SSH, FTP, SMTP, etc.)
//  2. HTTP probe: send GET request, parse Server header
//  3. TLS probe: negotiate TLS, extract certificate common name / subject
func ProbeResults(ctx context.Context, host string, results []PortResult) map[int]*ServiceInfo {
	return ProbeResultsSkipping(ctx, host, results, nil)
}

// ProbeResultsSkipping is ProbeResults for only the open ports not in skip —
// ports whose service is already identified need no further probing.
func ProbeResultsSkipping(ctx context.Context, host string, results []PortResult, skip map[int]bool) map[int]*ServiceInfo {
	services := map[int]*ServiceInfo{}
	var mu sync.Mutex

	sem := make(chan struct{}, probeWorkers)
	var wg sync.WaitGroup

	for i := range results {
		if !results[i].Open || skip[results[i].Port] {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return services
		}
		wg.Add(1)
		go func(r *PortResult) {
			defer wg.Done()
			defer func() { <-sem }()

			si := probePort(ctx, host, r)
			if si != nil {
				mu.Lock()
				services[r.Port] = si
				mu.Unlock()
			}
		}(&results[i])
	}
	wg.Wait()
	return services
}

func probePort(ctx context.Context, host string, r *PortResult) *ServiceInfo {
	// Phase 1: Try to fingerprint from existing banner (from the scan's
	// passive banner grab). Cheapest — no extra connection.
	if si := r.Fingerprint(); si != nil {
		return si
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", r.Port))

	// Implicit-TLS ports (HTTPS, SMTPS, IMAPS, ...) never speak plaintext, so
	// the NULL and HTTP probes would only burn their full timeouts against a
	// server waiting for a ClientHello. Go straight to TLS for them.
	if implicitTLSPorts[r.Port] {
		if si := probeTLS(ctx, addr, r); si != nil {
			return si
		}
	}

	// Phase 2: Active NULL probe — connect and wait for a banner the
	// passive grab might have missed (longer wait, clean connection).
	if si := probeNull(ctx, addr, r); si != nil {
		return si
	}

	// Phase 2b: client-first probe for services that never speak first
	// (Redis, memcached, PostgreSQL, RDP), tried on their well-known port.
	clientFirst := ClientFirstProbesAllowed(ctx)
	if clientFirst {
		if si := probeByPort(ctx, addr, r); si != nil {
			return si
		}
	}

	// Phase 3: HTTP probe — send a GET request. Most web services don't
	// send banners spontaneously.
	if si := probeHTTP(ctx, addr, r); si != nil {
		return si
	}

	// Phase 4: TLS probe — try a TLS handshake to identify HTTPS services
	// and extract certificate info.
	if si := probeTLS(ctx, addr, r); si != nil {
		return si
	}

	// Phase 5: a silent port that is not HTTP or TLS may still be a
	// client-first service on a non-default port (Redis on 6380, PostgreSQL
	// on 5433). A port that sent any greeting is server-first, so skip it.
	if clientFirst && r.Banner == "" {
		if si := probeClientFirstAnyPort(ctx, addr, r); si != nil {
			return si
		}
	}

	// Phase 6: Fall back to port-based guess.
	svc := FingerprintByPort(r.Port)
	if svc != "" {
		return &ServiceInfo{Product: svc, Service: svc}
	}
	return nil
}

type noClientFirstKey struct{}

// WithoutClientFirstProbes returns a context under which service probing
// sends no client-first protocol payload (Redis INFO, PostgreSQL SSLRequest,
// RDP X.224, MongoDB, AMQP, ZooKeeper, ...): only the passive banner read,
// an HTTP GET and a TLS handshake. Used by groma's --safe mode.
func WithoutClientFirstProbes(ctx context.Context) context.Context {
	return context.WithValue(ctx, noClientFirstKey{}, true)
}

// ClientFirstProbesAllowed reports whether ctx permits client-first probes.
func ClientFirstProbesAllowed(ctx context.Context) bool {
	off, _ := ctx.Value(noClientFirstKey{}).(bool)
	return !off
}

// dialProbe opens a paced probe connection (see WithPacing).
func dialProbe(ctx context.Context, addr string) (net.Conn, error) {
	return DialTCP(ctx, addr, probeTimeout)
}

// limitedReader bounds everything read from a probe connection.
func limitedReader(conn net.Conn) *bufio.Reader {
	return bufio.NewReader(io.LimitReader(conn, maxProbeReadBytes))
}

// probeNull connects and waits for a spontaneous banner.
func probeNull(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	conn, err := dialProbe(ctx, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(probeBannerWait))

	line, _ := netutil.ReadLineLimited(limitedReader(conn), maxProbeLine)
	banner := trimBanner(line)
	if banner == "" {
		return nil
	}
	r.Banner = banner
	if si := FingerprintBanner(banner); si != nil {
		return si
	}
	// An unnamed implementation of a recognised protocol still tells the
	// credential checker which protocol to speak.
	if svc := ServiceFromBanner(banner); svc != "" {
		return &ServiceInfo{Service: svc}
	}
	return nil
}

// probeHTTP sends an HTTP GET request and parses the response.
func probeHTTP(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	conn, err := dialProbe(ctx, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))

	req := httpProbeRequest(hostFromAddr(addr))
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil
	}

	reader := limitedReader(conn)
	var serverHeader, poweredBy string
	sawHTTP := false
	for i := 0; i < maxProbeHeaderLines; i++ {
		line, err := netutil.ReadLineLimited(reader, maxProbeLine)
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break // end of headers
		}
		if i == 0 && strings.HasPrefix(line, "HTTP/") {
			sawHTTP = true
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			serverHeader = trimBanner(line[7:])
		}
		if strings.HasPrefix(lower, "x-powered-by:") {
			poweredBy = trimBanner(line[13:])
		}
	}

	if serverHeader != "" {
		r.Banner = "Server: " + serverHeader
		if si := FingerprintBanner(r.Banner); si != nil {
			return si
		}
		// A generic or proxy Server header can hide the application that a
		// recognised X-Powered-By (PHP/8.1.2, Express) names precisely.
		if si := fingerprintPoweredBy(poweredBy); si != nil {
			return si
		}
		// Even without a match, record it.
		return &ServiceInfo{Product: serverHeader, Service: "http"}
	}
	if poweredBy != "" {
		r.Banner = "X-Powered-By: " + poweredBy
		if si := fingerprintPoweredBy(poweredBy); si != nil {
			return si
		}
		return &ServiceInfo{Product: poweredBy, Service: "http"}
	}
	if sawHTTP {
		// An HTTP server that names no product: keep the well-known port's
		// application name (grafana on 3000) as the product, as before.
		product := FingerprintByPort(r.Port)
		if product == "" {
			product = "http"
		}
		return &ServiceInfo{Product: product, Service: "http"}
	}
	return nil
}

// probeTLS tries a TLS handshake. If it succeeds, the port serves TLS.
func probeTLS(ctx context.Context, addr string, r *PortResult) (si *ServiceInfo) {
	conn, err := dialProbe(ctx, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, inspectionTLSConfig(hostFromAddr(addr), tls.VersionTLS10, 0))
	_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))

	if err := tlsConn.Handshake(); err != nil {
		return nil
	}
	defer tlsConn.Close()
	defer func() {
		if si != nil {
			si.TLS = true
		}
	}()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		cn := netutil.SanitizeText(state.PeerCertificates[0].Subject.CommonName, 0)
		if cn != "" {
			r.Banner = "TLS CN: " + cn
		}
	}

	// Many TLS services (SMTPS, IMAPS, POP3S) greet first, right after the
	// handshake. Read that greeting before anything else: sending an HTTP
	// request to a mail server is both noise and what used to mislabel
	// every such port as "https".
	// Known web-TLS ports wait for the client, so skip the greeting wait there.
	reader := limitedReader(tlsConn)
	if !webTLSPorts[r.Port] {
		_ = tlsConn.SetReadDeadline(time.Now().Add(tlsGreetingWait))
		greeting, _ := netutil.ReadLineLimited(reader, maxProbeLine)
		if g := trimBanner(greeting); g != "" {
			r.Banner = g
			if si := FingerprintBanner(r.Banner); si != nil {
				return si
			}
			label := tlsPortLabel(r.Port, "tls")
			return &ServiceInfo{Product: label, Service: label}
		}
	}

	// No greeting: try HTTP over TLS.
	_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))
	req := httpProbeRequest(hostFromAddr(addr))
	label := tlsPortLabel(r.Port, "tls")
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return &ServiceInfo{Product: label, Service: label}
	}

	isHTTP := false
	for i := 0; i < maxProbeHeaderLines; i++ {
		line, err := netutil.ReadLineLimited(reader, maxProbeLine)
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HTTP/") {
			isHTTP = true
		}
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "server:") {
			serverHeader := trimBanner(line[7:])
			r.Banner = "Server: " + serverHeader
			if si := FingerprintBanner(r.Banner); si != nil {
				if si.Service == "http" {
					si.Service = "https"
				}
				return si
			}
			return &ServiceInfo{Product: serverHeader, Service: "https"}
		}
	}
	if isHTTP {
		return &ServiceInfo{Product: "https", Service: "https"}
	}
	return &ServiceInfo{Product: label, Service: label}
}

// tlsPortLabel names a TLS service that gave no identifying banner: the
// well-known port's name when it is a TLS variant (smtps, imaps, ...),
// otherwise the generic fallback.
func tlsPortLabel(port int, fallback string) string {
	if name := FingerprintByPort(port); name != "" && name != "http" {
		return name
	}
	return fallback
}

// fingerprintPoweredBy identifies an X-Powered-By header value, or nil.
func fingerprintPoweredBy(value string) *ServiceInfo {
	if value == "" {
		return nil
	}
	return FingerprintBanner("X-Powered-By: " + value)
}

// httpProbeRequest is the minimal GET every HTTP probe sends. An IPv6
// literal must be bracketed in the Host header (RFC 7230 section 5.4); a
// bare "::1" is a malformed request some servers reject outright.
func httpProbeRequest(host string) string {
	if strings.Contains(host, ":") {
		// The zone ("%eth0") is local routing information, not part of the
		// authority a server knows itself by.
		if i := strings.IndexByte(host, '%'); i >= 0 {
			host = host[:i]
		}
		host = "[" + host + "]"
	}
	return fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: groma/1.0\r\nAccept: */*\r\n\r\n", host)
}

func hostFromAddr(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}
