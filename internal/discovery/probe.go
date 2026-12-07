package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	probeTimeout    = 5 * time.Second
	probeBannerWait = 2 * time.Second
	probeWorkers    = 20

	// tlsGreetingWait is how long to wait for a server-first greeting after
	// a completed TLS handshake before falling back to an HTTP request.
	tlsGreetingWait = 1500 * time.Millisecond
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
		wg.Add(1)
		sem <- struct{}{}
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
	if si := probeByPort(ctx, addr, r); si != nil {
		return si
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

	// Phase 5: Fall back to port-based guess.
	svc := FingerprintByPort(r.Port)
	if svc != "" {
		return &ServiceInfo{Product: svc}
	}
	return nil
}

// probeNull connects and waits for a spontaneous banner.
func probeNull(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(probeBannerWait))

	reader := bufio.NewReader(conn)
	line, _ := reader.ReadString('\n')
	banner := trimBanner(line)
	if banner != "" {
		r.Banner = banner
		return FingerprintBanner(banner)
	}
	return nil
}

// probeHTTP sends an HTTP GET request and parses the response.
func probeHTTP(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(probeTimeout))

	host, _, _ := net.SplitHostPort(addr)
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: groma/1.0\r\nAccept: */*\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil
	}

	reader := bufio.NewReader(conn)
	var serverHeader string
	var poweredBy string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break // end of headers
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			serverHeader = strings.TrimSpace(line[7:])
		}
		if strings.HasPrefix(lower, "x-powered-by:") {
			poweredBy = strings.TrimSpace(line[13:])
		}
	}

	if serverHeader != "" {
		// Try to fingerprint from the Server header.
		if si := FingerprintBanner("Server: " + serverHeader); si != nil {
			r.Banner = "Server: " + serverHeader
			return si
		}
		// Even without a match, record it.
		r.Banner = "Server: " + serverHeader
		return &ServiceInfo{Product: serverHeader}
	}
	if poweredBy != "" {
		return &ServiceInfo{Product: poweredBy}
	}
	return nil
}

// probeTLS tries a TLS handshake. If it succeeds, the port serves TLS.
func probeTLS(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         hostFromAddr(addr),
	})
	tlsConn.SetDeadline(time.Now().Add(probeTimeout))

	if err := tlsConn.Handshake(); err != nil {
		return nil
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		cn := state.PeerCertificates[0].Subject.CommonName
		if cn != "" {
			r.Banner = "TLS CN: " + cn
		}
	}

	// Many TLS services (SMTPS, IMAPS, POP3S) greet first, right after the
	// handshake. Read that greeting before anything else: sending an HTTP
	// request to a mail server is both noise and what used to mislabel
	// every such port as "https".
	// Known web-TLS ports wait for the client, so skip the greeting wait there.
	reader := bufio.NewReader(tlsConn)
	if !webTLSPorts[r.Port] {
		_ = tlsConn.SetReadDeadline(time.Now().Add(tlsGreetingWait))
		if greeting, _ := reader.ReadString('\n'); strings.TrimSpace(greeting) != "" {
			r.Banner = trimBanner(greeting)
			if si := FingerprintBanner(r.Banner); si != nil {
				return si
			}
			return &ServiceInfo{Product: tlsPortLabel(r.Port, "tls")}
		}
	}

	// No greeting: try HTTP over TLS.
	_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))
	host := hostFromAddr(addr)
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: groma/1.0\r\nAccept: */*\r\n\r\n", host)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return &ServiceInfo{Product: tlsPortLabel(r.Port, "tls")}
	}

	isHTTP := false
	for {
		line, err := reader.ReadString('\n')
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
			serverHeader := strings.TrimSpace(line[7:])
			r.Banner = "Server: " + serverHeader
			if si := FingerprintBanner("Server: " + serverHeader); si != nil {
				return si
			}
			return &ServiceInfo{Product: serverHeader}
		}
	}
	if isHTTP {
		return &ServiceInfo{Product: "https"}
	}
	return &ServiceInfo{Product: tlsPortLabel(r.Port, "tls")}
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

func hostFromAddr(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}
