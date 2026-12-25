package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/core"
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
var webTLSPorts = map[int]bool{443: true, 2376: true, 6443: true, 8443: true, 9443: true, 10250: true}

// implicitTLSPorts are well-known ports where TLS starts at connect.
var implicitTLSPorts = map[int]bool{
	443: true, 465: true, 636: true, 990: true, 993: true, 995: true,
	2376: true, 5671: true, 6443: true, 8443: true, 8883: true, 9443: true,
	10250: true,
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
	services, _ := ProbeResultsDetailed(ctx, host, results, skip)
	return services
}

// ProbeResultsDetailed is ProbeResultsSkipping that also reports, per port,
// the last dial error of every open port no probe could even connect to: a
// port the sweep saw open that now refuses or times out was not identified
// for lack of a connection, not because it is unidentifiable, and the
// caller must say so rather than report it as merely unknown.
func ProbeResultsDetailed(ctx context.Context, host string, results []PortResult, skip map[int]bool) (map[int]*ServiceInfo, map[int]error) {
	services := map[int]*ServiceInfo{}
	unreachable := map[int]error{}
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
			return services, unreachable
		}
		wg.Add(1)
		go func(r *PortResult) {
			defer wg.Done()
			defer func() { <-sem }()

			pctx, tracker := TrackDials(ctx)
			si := probePort(pctx, host, r)
			if si != nil && si.Source == "" {
				si.Source = core.ServiceSourceProbe
			}
			err, failed := tracker.Unreachable()
			mu.Lock()
			defer mu.Unlock()
			if si != nil {
				services[r.Port] = si
			}
			if failed {
				unreachable[r.Port] = err
			}
		}(&results[i])
	}
	wg.Wait()
	return services, unreachable
}

func probePort(ctx context.Context, host string, r *PortResult) *ServiceInfo {
	// Phase 1: Try to fingerprint from existing banner (from the scan's
	// passive banner grab). Cheapest — no extra connection.
	if si := r.Fingerprint(); si != nil {
		si.Source = core.ServiceSourceBanner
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
		si.Source = core.ServiceSourceBanner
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
		return &ServiceInfo{Product: svc, Service: svc, Source: core.ServiceSourcePort}
	}
	return nil
}

// NoPayloadPort reports whether port must never be sent anything but a
// connection. A JetDirect printer prints whatever reaches 9100-9107; under
// safe the industrial-control ports are included, whose stacks are fragile
// (S7/ISO-TSAP 102, Modbus 502, DNP3 20000, EtherNet/IP 44818).
func NoPayloadPort(port int, safe bool) bool {
	switch port {
	case 102, 502, 20000, 44818:
		return safe
	}
	return port >= 9100 && port <= 9107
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

	rep := readHTTPReply(conn, limitedReader(conn))
	if rep.tlsRequired {
		// A TLS listener answering a cleartext request with "speak HTTPS":
		// leave the port to the TLS probe instead of calling it http.
		return nil
	}

	if rep.mongoNative {
		// Not a web server: a MongoDB on any port. Ask it properly (the
		// buildInfo command answers before authentication) for the version.
		if pp, ok := mongoPortProbe(); ok && ClientFirstProbesAllowed(ctx) {
			if si := runPortProbe(ctx, addr, pp, clientFirstAnyPortWait); si != nil {
				return si
			}
		}
		return &ServiceInfo{Product: "MongoDB", CPEs: []string{"cpe:/a:mongodb:mongodb"}, Service: "mongodb"}
	}

	var si *ServiceInfo
	switch {
	case rep.server != "":
		r.Banner = "Server: " + rep.server
		si = FingerprintBanner(r.Banner)
		if si == nil {
			// A generic or proxy Server header can hide the application that
			// a recognised X-Powered-By (PHP/8.1.2, Express) names precisely.
			si = fingerprintPoweredBy(rep.poweredBy)
		}
		si = fingerprintTitle(si, rep.title)
		if si == nil {
			// Even without a match, record it.
			si = &ServiceInfo{Product: rep.server, Service: "http"}
		}
	case rep.poweredBy != "":
		r.Banner = "X-Powered-By: " + rep.poweredBy
		if si = fingerprintTitle(fingerprintPoweredBy(rep.poweredBy), rep.title); si == nil {
			si = &ServiceInfo{Product: rep.poweredBy, Service: "http"}
		}
	case rep.isHTTP:
		// An HTTP server that names no product: keep the well-known port's
		// application name (grafana on 3000) as the product, as before.
		product := FingerprintByPort(r.Port)
		if product == "" {
			product = "http"
		}
		if si = fingerprintTitle(nil, rep.title); si == nil {
			si = &ServiceInfo{Product: product, Service: "http"}
		}
	default:
		return nil
	}
	rep.annotate(si)
	return si
}

// probeTLS tries a TLS handshake. If it succeeds, the port serves TLS.
func probeTLS(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	si := probeTLSOnce(ctx, addr, r)
	// A TLS port that completed the handshake but answered neither a
	// greeting nor an HTTP request is usually a loaded or rate-limiting web
	// front end that dropped this one request (the same port identified
	// fine on other runs). Ask once more before settling for plain "tls".
	if si != nil && si.Service == tlsPortLabel(r.Port, "tls") && si.Note == "" && (r.Banner == "" || strings.HasPrefix(r.Banner, "TLS CN:")) {
		if again := probeTLSOnce(ctx, addr, r); again != nil && again.Service != si.Service {
			return again
		}
	}
	return si
}

func probeTLSOnce(ctx context.Context, addr string, r *PortResult) (si *ServiceInfo) {
	conn, err := dialProbe(ctx, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, inspectionTLSConfig(hostFromAddr(addr), tls.VersionTLS10, 0))
	_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))

	label, labelSource := tlsPortLabel(r.Port, "tls"), core.ServiceSourcePort
	if label == "tls" {
		labelSource = core.ServiceSourceProbe // all the handshake proved
	}
	if err := tlsConn.Handshake(); err != nil {
		// Only a TLS server answers a ClientHello with a TLS alert. The
		// usual cause is a virtual-hosting front end that refuses a
		// handshake without SNI (groma connects by address).
		if alert, ok := tlsAlert(err); ok {
			return &ServiceInfo{Product: label, Service: label, TLS: true, Source: labelSource,
				Note: "TLS handshake refused (" + alert + "); the server may require SNI"}
		}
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
			return &ServiceInfo{Product: label, Service: label, Source: labelSource}
		}
	}

	// No greeting: try HTTP over TLS.
	_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))
	req := httpProbeRequest(hostFromAddr(addr))
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return &ServiceInfo{Product: label, Service: label, Source: labelSource}
	}

	rep := readHTTPReply(tlsConn, reader)
	switch {
	case rep.server != "":
		r.Banner = "Server: " + rep.server
		if si = fingerprintTitle(FingerprintBanner(r.Banner), rep.title); si != nil {
			if si.Service == "http" {
				si.Service = "https"
			}
		} else {
			si = &ServiceInfo{Product: rep.server, Service: "https"}
		}
	case rep.isHTTP:
		if si = fingerprintTitle(nil, rep.title); si == nil {
			si = &ServiceInfo{Product: "https", Service: "https"}
		} else if si.Service == "http" {
			si.Service = "https"
		}
	default:
		// No HTTP/1 answer: a server that only speaks HTTP/2 needs ALPN to
		// say so. Ask once (a separate handshake, so servers that would pick
		// h2 when offered still served the HTTP/1 request above). Close
		// this connection first: a paced one holds a gate slot.
		tlsConn.Close()
		if negotiatedALPN(ctx, addr, hostFromAddr(addr), probeTimeout) == "h2" {
			return &ServiceInfo{Product: "https", Service: "https", Note: "HTTP/2 only (ALPN h2)"}
		}
		return &ServiceInfo{Product: label, Service: label, Source: labelSource}
	}
	rep.annotate(si)
	return si
}

// maxProbeBody caps how much of an HTTP reply body is read for its <title>,
// and probeBodyWait how long the body may take once the headers arrived.
const (
	maxProbeBody  = 16 << 10
	probeBodyWait = 1500 * time.Millisecond
	// maxWebDetail caps each web detail kept for the evidence.
	maxWebDetail = 120
)

// httpReply is what readHTTPReply learned from one HTTP response.
type httpReply struct {
	isHTTP      bool
	server      string
	poweredBy   string
	location    string
	title       string
	tlsRequired bool
	// mongoNative is MongoDB's reply to an HTTP request on its native
	// driver port (it answers in HTTP, then closes).
	mongoNative bool
}

// tlsRequiredMarkers are the bodies common servers send when a cleartext
// request reaches a TLS-only port (Go, nginx, Apache, Tomcat).
var tlsRequiredMarkers = []string{
	"http request to an https server",
	"plain http request was sent to https port",
	"speaking plain http to an ssl-enabled server",
	"this combination of host and port requires tls",
}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// readHTTPReply reads the status line and headers (bounded) and, for an
// HTTP reply, a bounded prefix of the body for its <title>.
func readHTTPReply(conn net.Conn, reader *bufio.Reader) httpReply {
	var rep httpReply
	for i := 0; i < maxProbeHeaderLines; i++ {
		line, err := netutil.ReadLineLimited(reader, maxProbeLine)
		if err != nil {
			return rep
		}
		line = strings.TrimSpace(line)
		if i == 0 && strings.HasPrefix(line, "HTTP/") {
			rep.isHTTP = true
		}
		if line == "" {
			break // end of headers
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "server":
			rep.server = trimBanner(value)
		case "x-powered-by":
			rep.poweredBy = trimBanner(value)
		case "location":
			rep.location = strings.TrimSpace(value)
		}
	}
	if !rep.isHTTP {
		return rep
	}
	body := readBodyPrefix(conn, reader)
	if m := htmlTitleRe.FindSubmatch(body); m != nil {
		rep.title = strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
	}
	lower := strings.ToLower(string(body))
	rep.mongoNative = strings.Contains(lower, "trying to access mongodb over http")
	for _, marker := range tlsRequiredMarkers {
		if strings.Contains(lower, marker) {
			rep.tlsRequired = true
			break
		}
	}
	return rep
}

// readBodyPrefix reads the body until its </title> arrives, the peer
// closes, maxProbeBody bytes were read or probeBodyWait passes — so a
// keep-alive server that never closes costs at most the wait.
func readBodyPrefix(conn net.Conn, reader *bufio.Reader) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(probeBodyWait))
	body := make([]byte, 0, 4096)
	chunk := make([]byte, 4096)
	for len(body) < maxProbeBody {
		n, err := reader.Read(chunk[:min(len(chunk), maxProbeBody-len(body))])
		body = append(body, chunk[:n]...)
		if err != nil || bytes.Contains(bytes.ToLower(body), []byte("</title>")) {
			break
		}
	}
	return body
}

// annotate copies the reply's web details, sanitized and capped, onto si.
func (rep httpReply) annotate(si *ServiceInfo) {
	si.HTTPServer = netutil.SanitizeText(rep.server, maxWebDetail)
	si.HTTPTitle = netutil.SanitizeText(rep.title, maxWebDetail)
	si.RedirectHost = redirectHost(rep.location)
}

// redirectHost is the host (and port) a Location header points to, or ""
// for a relative redirect or an unparsable value. Only the authority is
// kept: paths and query strings can carry session tokens.
func redirectHost(location string) string {
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil || u.Host == "" {
		return ""
	}
	return netutil.SanitizeText(u.Host, maxWebDetail)
}

// tlsAlert reports whether a failed handshake ended in an alert the server
// sent, returning its sanitized text.
func tlsAlert(err error) (string, bool) {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" {
		return netutil.SanitizeText(opErr.Err.Error(), 64), true
	}
	return "", false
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

// fingerprintTitle returns the application a page title names when the
// headers named none, or one without a version (a reverse proxy in front of
// the application); otherwise header is returned unchanged.
func fingerprintTitle(header *ServiceInfo, title string) *ServiceInfo {
	if title == "" || (header != nil && header.Version != "") {
		return header
	}
	// Only the title rules: page text must not be able to pose as a header.
	if si := matchRules("Title: "+netutil.SanitizeText(title, maxWebDetail), "title-"); si != nil {
		return si
	}
	return header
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
