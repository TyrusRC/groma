package discovery

import (
	"bytes"
	"context"
	"crypto/dsa" //nolint:staticcheck // only to recognise DSA certificate keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

// Weakness is one actively-proven configuration weakness found on an open
// port (a TLS/SSL or SSH hygiene problem). It carries a stable Code and a
// human-readable Detail; the scan layer maps the Code to a severity, CWE
// and remediation. Every Weakness is observed, never version-inferred, so
// it is a confirmed finding with no false-positive risk.
type Weakness struct {
	Port   int
	Code   string
	Detail string
}

// InspectTLS reports TLS/SSL weaknesses on one port, preceded by one
// informational "tls-info" entry (negotiated version, cipher, ALPN, key and
// signature). It only emits what it actively observes: an expired /
// not-yet-valid / self-signed certificate, a weak certificate key (RSA/DSA
// under 2048 bits) or signature (MD5/SHA-1, CA-signed certificates only),
// a certificate that does not cover the scanned hostname, support for a
// deprecated protocol version (TLS 1.0 / 1.1), and acceptance of a weak
// cipher suite (RC4, 3DES). If the port does not complete a TLS handshake
// at all, it returns nil — a plain TCP service is not a finding.
//
// The error is non-nil when a handshake was cut off (timeout, or a close the
// server does not repeat as a rule for that version) rather than answered, so
// the result may lack weaknesses. known says the port is known to speak TLS:
// only then is a first handshake that is cut off tried again.
//
// Tool limits, not clean results: SSLv3, export and NULL suites are not
// probed because Go's TLS stack cannot negotiate them at all.
func InspectTLS(ctx context.Context, host string, port int, timeout time.Duration, known bool) ([]Weakness, error) {
	return inspectTLSWith(ctx, &tlsProber{ctx: ctx, host: host, timeout: timeout}, port, known)
}

// inspectTLSWith runs the inspection with p, whose start func (if any) upgrades
// each connection to the point where a ClientHello is expected.
func inspectTLSWith(ctx context.Context, p *tlsProber, port int, known bool) ([]Weakness, error) {
	host, timeout := p.host, p.timeout
	p.addr = net.JoinHostPort(host, strconv.Itoa(port))
	addr := p.addr

	state, err := p.handshake(tls.VersionTLS10, 0, nil)
	if known && isTLSCutOff(err) {
		if werr := sleepUntil(ctx, time.Now().Add(tlsRetryWait)); werr == nil {
			state, err = p.handshake(tls.VersionTLS10, 0, nil)
		}
	}
	if err != nil || len(state.PeerCertificates) == 0 {
		if !isTLSCutOff(err) {
			err = nil // not a TLS port, or one that refuses this client
		}
		return nil, err
	}
	leaf := state.PeerCertificates[0]

	alpn := ""
	if p.start == nil {
		alpn = negotiatedALPN(ctx, addr, host, timeout)
	}
	weaknesses := []Weakness{tlsInfo(port, state, alpn)}
	weaknesses = append(weaknesses, evaluateCert(port, leaf, time.Now())...)
	if w, ok := hostnameMismatch(port, host, leaf); ok {
		weaknesses = append(weaknesses, w)
	}

	// A server that negotiates TLS 1.0 or 1.1 is a confirmed weak-protocol
	// finding. Probe each version explicitly (Min==Max) so success proves
	// the server actually speaks it, rather than inferring from the default
	// handshake (which a modern client floors at TLS 1.2).
	for _, v := range []struct {
		ver  uint16
		name string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
	} {
		state, ok := p.try(v.ver, v.ver, nil)
		if !ok {
			continue
		}
		weaknesses = append(weaknesses, Weakness{
			Port:   port,
			Code:   "tls-weak-protocol",
			Detail: fmt.Sprintf("server negotiates deprecated %s (cipher %s)", v.name, tls.CipherSuiteName(state.CipherSuite)),
		})
	}

	if accepted := weakCiphersAccepted(p); len(accepted) > 0 {
		weaknesses = append(weaknesses, Weakness{
			Port:   port,
			Code:   "tls-weak-cipher",
			Detail: "server accepts weak cipher suite(s): " + strings.Join(accepted, ", "),
		})
	}
	return weaknesses, p.verdict()
}

// tlsRetryWait is the pause before a handshake that was cut off is retried.
const tlsRetryWait = 500 * time.Millisecond

// tlsProber runs the version and cipher handshakes of one inspection and
// remembers the ones that were cut off instead of answered.
type tlsProber struct {
	ctx        context.Context
	addr, host string
	timeout    time.Duration
	start      func(net.Conn) error // nil for implicit TLS
	closed     error                // the server closed the connection, twice
	err        error                // timed out or unreachable: inconclusive
}

// try reports whether the server completes a handshake bounded by [min,max]
// with suites. One that is cut off is tried once more.
func (p *tlsProber) try(min, max uint16, suites []uint16) (tls.ConnectionState, bool) {
	for attempt := 0; ; attempt++ {
		state, err := p.handshake(min, max, suites)
		if err == nil {
			return state, true
		}
		if !isTLSCutOff(err) {
			return state, false
		}
		if attempt == 0 && sleepUntil(p.ctx, time.Now().Add(tlsRetryWait)) == nil {
			continue
		}
		if errors.Is(err, errTLSClosed) {
			p.closed = err
		} else {
			p.err = err
		}
		return state, false
	}
}

// verdict is the inspection's error. Many servers (Schannel, some load
// balancers) refuse a version or cipher by closing the connection without an
// alert, which looks like a dropped connection: it counts as a refusal when it
// happened twice and an ordinary handshake still works right after.
func (p *tlsProber) verdict() error {
	if p.err == nil && p.closed != nil {
		if _, err := p.handshake(tls.VersionTLS10, 0, nil); err != nil {
			return p.closed
		}
	}
	return p.err
}

// MaySpeakImplicitTLS reports whether InspectTLS can find anything on r: an
// open port that did not send a cleartext greeting unprompted. A server that
// speaks first (SSH, FTP, SMTP, MySQL, ...) is not an implicit-TLS listener,
// which always waits for the ClientHello, so skipping it saves a failed
// handshake per port and never hides a TLS finding.
func MaySpeakImplicitTLS(r PortResult) bool {
	return r.Open && len(r.Raw) == 0
}

// weakCipherSuites are the broken suites Go can still offer: RC4 (biased
// keystream, RFC 7465) and 3DES (64-bit block, Sweet32).
var weakCipherSuites = func() []uint16 {
	var ids []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		if strings.Contains(cs.Name, "_RC4_") || strings.Contains(cs.Name, "_3DES_") {
			ids = append(ids, cs.ID)
		}
	}
	return ids
}()

// weakCiphersAccepted offers only weak suites and records which one the
// server picks, then removes it and offers the rest again, so every weak
// suite the server accepts is listed. Bounded by len(weakCipherSuites)+1
// handshakes.
func weakCiphersAccepted(p *tlsProber) []string {
	offer := append([]uint16(nil), weakCipherSuites...)
	var accepted []string
	for len(offer) > 0 {
		state, ok := p.try(tls.VersionTLS10, tls.VersionTLS12, offer)
		if !ok {
			break
		}
		idx := -1
		for i, id := range offer {
			if id == state.CipherSuite {
				idx = i
			}
		}
		if idx < 0 {
			break // the server picked something we did not offer: never trust it
		}
		accepted = append(accepted, tls.CipherSuiteName(state.CipherSuite))
		offer = append(offer[:idx], offer[idx+1:]...)
	}
	return accepted
}

// hostnameMismatch reports a certificate that does not cover the scanned
// name. Only a hostname target is checked: scanning by IP says nothing
// about which name clients use, so a mismatch there is not evidence.
func hostnameMismatch(port int, host string, leaf *x509.Certificate) (Weakness, bool) {
	if host == "" || isIPLiteral(host) {
		return Weakness{}, false
	}
	if leaf.VerifyHostname(host) == nil {
		return Weakness{}, false
	}
	const maxListedNames = 10
	source := leaf.DNSNames
	if len(source) == 0 && leaf.Subject.CommonName != "" {
		source = []string{leaf.Subject.CommonName}
	}
	names := make([]string, 0, min(len(source), maxListedNames)+1)
	for i, n := range source {
		if i == maxListedNames {
			names = append(names, "...")
			break
		}
		names = append(names, netutil.SanitizeText(n, 0))
	}
	return Weakness{
		Port:   port,
		Code:   "tls-cert-hostname-mismatch",
		Detail: fmt.Sprintf("certificate does not cover %s (names: %s)", host, strings.Join(names, ", ")),
	}, true
}

// evaluateCert checks a leaf certificate for validity-window and
// self-signed problems. Pure (no network) so it is unit-tested directly.
func evaluateCert(port int, leaf *x509.Certificate, now time.Time) []Weakness {
	var w []Weakness
	switch {
	case now.After(leaf.NotAfter):
		w = append(w, Weakness{
			Port:   port,
			Code:   "tls-cert-expired",
			Detail: fmt.Sprintf("certificate expired %s", leaf.NotAfter.UTC().Format("2006-01-02")),
		})
	case now.Before(leaf.NotBefore):
		w = append(w, Weakness{
			Port:   port,
			Code:   "tls-cert-not-yet-valid",
			Detail: fmt.Sprintf("certificate not valid until %s", leaf.NotBefore.UTC().Format("2006-01-02")),
		})
	}
	if isSelfSigned(leaf) {
		w = append(w, Weakness{
			Port:   port,
			Code:   "tls-cert-self-signed",
			Detail: "certificate is self-signed (issuer equals subject and self-signature verifies)",
		})
	}
	if desc, weak := weakPublicKey(leaf); weak {
		w = append(w, Weakness{
			Port:   port,
			Code:   "tls-cert-weak-key",
			Detail: "certificate public key is " + desc + " (minimum 2048-bit RSA/DSA)",
		})
	}
	// A self-issued certificate's own signature carries no trust (nothing
	// verifies it against an issuer), so its algorithm is not a finding. The
	// DN comparison alone decides here: Go refuses to verify SHA-1
	// signatures, so isSelfSigned cannot recognise a SHA-1 self-signed one.
	if !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && weakSignatureAlgorithms[leaf.SignatureAlgorithm] {
		w = append(w, Weakness{
			Port:   port,
			Code:   "tls-cert-weak-signature",
			Detail: "certificate is signed with " + leaf.SignatureAlgorithm.String() + " (collision-prone hash)",
		})
	}
	return w
}

// minFiniteFieldKeyBits is the smallest acceptable RSA/DSA modulus (NIST SP
// 800-131A, CA/Browser Forum baseline requirements).
const minFiniteFieldKeyBits = 2048

// weakSignatureAlgorithms are certificate signatures over a hash with
// practical collision attacks (MD2, MD5, SHA-1).
var weakSignatureAlgorithms = map[x509.SignatureAlgorithm]bool{
	x509.MD2WithRSA:    true,
	x509.MD5WithRSA:    true,
	x509.SHA1WithRSA:   true,
	x509.DSAWithSHA1:   true,
	x509.ECDSAWithSHA1: true,
}

// weakPublicKey reports a certificate key below minFiniteFieldKeyBits, with
// a description such as "RSA 1024-bit". Elliptic-curve keys Go can parse
// (P-224 and up, Ed25519) are not flagged.
func weakPublicKey(c *x509.Certificate) (string, bool) {
	desc, bits := publicKeyDesc(c)
	switch c.PublicKey.(type) {
	case *rsa.PublicKey, *dsa.PublicKey: //nolint:staticcheck // DSA is inspected, never used
		return desc, bits > 0 && bits < minFiniteFieldKeyBits
	}
	return desc, false
}

// publicKeyDesc names a certificate's key type and size ("RSA 2048-bit").
func publicKeyDesc(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return fmt.Sprintf("RSA %d-bit", bits), bits
	case *dsa.PublicKey: //nolint:staticcheck // DSA is inspected, never used
		bits := k.P.BitLen()
		return fmt.Sprintf("DSA %d-bit", bits), bits
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA %d-bit (%s)", bits, k.Curve.Params().Name), bits
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return c.PublicKeyAlgorithm.String(), 0
}

// tlsInfo is the informational summary of a TLS port: the highest version
// the server negotiates with a client offering up to TLS 1.3, the cipher,
// the ALPN protocol (if any) and the certificate's key and signature. It is
// observed, not a weakness, and is mapped to severity info.
func tlsInfo(port int, state tls.ConnectionState, alpn string) Weakness {
	leaf := state.PeerCertificates[0]
	key, _ := publicKeyDesc(leaf)
	if alpn == "" {
		alpn = "none"
	}
	return Weakness{
		Port: port,
		Code: "tls-info",
		Detail: fmt.Sprintf("negotiated %s (%s); ALPN %s; certificate %s, signed %s",
			tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite),
			netutil.SanitizeText(alpn, 32), key, leaf.SignatureAlgorithm),
	}
}

// alpnOffer is what a browser would offer. ALPN gets its own handshake: a
// server with no protocol in common may abort it, which must not cost the
// certificate inspection above.
var alpnOffer = []string{"h2", "http/1.1"}

// negotiatedALPN returns the ALPN protocol the server selects from
// alpnOffer, or "" when it selects none or the handshake fails.
func negotiatedALPN(ctx context.Context, addr, host string, timeout time.Duration) string {
	conn, err := DialTCP(ctx, addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	cfg := inspectionTLSConfig(host, tls.VersionTLS10, 0)
	cfg.NextProtos = alpnOffer
	tlsConn := tls.Client(conn, cfg)
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		return ""
	}
	return tlsConn.ConnectionState().NegotiatedProtocol
}

// isSelfSigned is true only when the issuer DN equals the subject DN AND
// the certificate's own public key verifies its signature. Requiring the
// signature check (not just the DN match) keeps this false-positive-free:
// a cert merely sharing a DN with its issuer is not flagged.
func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// allCipherSuites is every TLS 1.0-1.2 suite Go implements, secure and
// insecure. Go 1.22+ dropped RSA key exchange and 3DES from the default
// client list, so a TLS 1.0-only legacy server would fail the handshake
// and its weak-protocol and certificate findings would go unreported;
// offering everything is what an inspection probe needs.
var allCipherSuites = func() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}()

// inspectionTLSConfig is the client config for every inspection probe:
// verification off (groma reports what the server serves, it never trusts
// it), all suites offered, version bounded by [min,max] (max 0 = default).
func inspectionTLSConfig(serverName string, min, max uint16) *tls.Config {
	if isIPLiteral(serverName) {
		serverName = "" // an address is not an SNI name; a zone ("%eth0") never is
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // inspection probe: groma reports what the server serves, never trusts it
		ServerName:         serverName,
		MinVersion:         min,
		CipherSuites:       allCipherSuites,
	}
	if max != 0 {
		cfg.MaxVersion = max
	}
	return cfg
}

var (
	// errTLSRefused: the server answered the ClientHello with something other
	// than a handshake we can complete (an alert, another version, not TLS).
	errTLSRefused = errors.New("tls: handshake refused")
	// errTLSClosed: the server closed the connection without an answer.
	errTLSClosed = errors.New("tls: connection closed during the handshake")
)

// isTLSCutOff reports a handshake that failed without an answer.
func isTLSCutOff(err error) bool { return err != nil && !errors.Is(err, errTLSRefused) }

// handshake dials and attempts a TLS handshake bounded by [min,max]
// (max == 0 means the library default), offering suites (nil = every
// suite). The error wraps errTLSRefused when the server answered and
// errTLSClosed when it hung up; anything else is a timeout or dial failure.
func (p *tlsProber) handshake(min, max uint16, suites []uint16) (tls.ConnectionState, error) {
	ctx, addr, host, timeout := p.ctx, p.addr, p.host, p.timeout
	conn, err := DialTCP(ctx, addr, timeout)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if p.start != nil {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if err := p.start(conn); err != nil {
			return tls.ConnectionState{}, err
		}
	}

	cfg := inspectionTLSConfig(host, min, max)
	if suites != nil {
		cfg.CipherSuites = suites
	}
	tlsConn := tls.Client(conn, cfg)
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		var netErr net.Error
		switch _, alert := tlsAlert(err); {
		case alert:
			err = fmt.Errorf("%w: %w", errTLSRefused, err)
		case errors.As(err, &netErr) && netErr.Timeout():
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
			err = fmt.Errorf("%w: %w", errTLSClosed, err)
		default:
			err = fmt.Errorf("%w: %w", errTLSRefused, err)
		}
		return tls.ConnectionState{}, err
	}
	return tlsConn.ConnectionState(), nil
}

// isIPLiteral reports whether host is an IP address, with or without an
// IPv6 zone ("fe80::1%eth0"), which net.ParseIP rejects.
func isIPLiteral(host string) bool {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.IsValid()
}
