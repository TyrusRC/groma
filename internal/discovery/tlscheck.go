package discovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"time"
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

// InspectTLS reports TLS/SSL weaknesses on one port. It only emits what it
// actively observes: an expired / not-yet-valid / self-signed certificate,
// and support for a deprecated protocol version (TLS 1.0 / 1.1). If the
// port does not complete a TLS handshake at all, it returns nil — a plain
// TCP service is not a finding. SSLv3 is not probed because Go's TLS stack
// can no longer negotiate it, so its absence here is a tool limit, not a
// clean result.
func InspectTLS(ctx context.Context, host string, port int, timeout time.Duration) []Weakness {
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	leaf := grabLeafCert(ctx, addr, host, timeout)
	if leaf == nil {
		return nil // not a TLS port (or unreachable) — nothing to report
	}

	weaknesses := evaluateCert(port, leaf, time.Now())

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
		if tlsVersionSupported(ctx, addr, host, v.ver, timeout) {
			weaknesses = append(weaknesses, Weakness{
				Port:   port,
				Code:   "tls-weak-protocol",
				Detail: "server negotiates deprecated " + v.name,
			})
		}
	}
	return weaknesses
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
	return w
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

// grabLeafCert completes one permissive handshake (any TLS >= 1.0) and
// returns the leaf certificate, or nil if the port is not TLS / unreachable.
func grabLeafCert(ctx context.Context, addr, host string, timeout time.Duration) *x509.Certificate {
	state, ok := tlsHandshake(ctx, addr, host, tls.VersionTLS10, 0, timeout)
	if !ok || len(state.PeerCertificates) == 0 {
		return nil
	}
	return state.PeerCertificates[0]
}

// tlsVersionSupported reports whether the server completes a handshake
// pinned to exactly version v.
func tlsVersionSupported(ctx context.Context, addr, host string, v uint16, timeout time.Duration) bool {
	_, ok := tlsHandshake(ctx, addr, host, v, v, timeout)
	return ok
}

// tlsHandshake dials addr and attempts a TLS handshake bounded by [min,max]
// (max == 0 means the library default). Certificate verification is
// disabled on purpose: groma inspects whatever the server presents, it does
// not trust it. Returns the connection state and whether the handshake
// succeeded.
func tlsHandshake(ctx context.Context, addr, host string, min, max uint16, timeout time.Duration) (tls.ConnectionState, bool) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, false
	}
	defer conn.Close()

	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // inspection probe: groma reports what the server serves, never trusts it
		ServerName:         host,
		MinVersion:         min,
	}
	if max != 0 {
		cfg.MaxVersion = max
	}
	tlsConn := tls.Client(conn, cfg)
	tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		return tls.ConnectionState{}, false
	}
	return tlsConn.ConnectionState(), true
}
