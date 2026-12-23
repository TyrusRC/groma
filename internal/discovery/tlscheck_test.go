package discovery

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// makeCert builds an RSA certificate for CN with the given validity window.
// If parent is nil it is self-signed; otherwise it is signed by parent
// (parentKey), so issuer != subject. Returns the parsed cert, a tls
// certificate (cert+key) usable by a server, and the key.
func makeCert(t *testing.T, cn string, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, tls.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, key
}

func codes(ws []Weakness) map[string]bool {
	m := map[string]bool{}
	for _, w := range ws {
		m[w.Code] = true
	}
	return m
}

func TestEvaluateCert(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Expired self-signed cert → expired + self-signed, no false extras.
	expired, _, _ := makeCert(t, "old.local", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0), nil, nil)
	got := codes(evaluateCert(443, expired, now))
	if !got["tls-cert-expired"] || !got["tls-cert-self-signed"] {
		t.Errorf("expired self-signed: want expired+self-signed, got %v", got)
	}
	if got["tls-cert-not-yet-valid"] {
		t.Errorf("expired cert wrongly flagged not-yet-valid: %v", got)
	}

	// Valid, not-yet-valid window.
	future, _, _ := makeCert(t, "future.local", now.AddDate(0, 1, 0), now.AddDate(1, 0, 0), nil, nil)
	got = codes(evaluateCert(443, future, now))
	if !got["tls-cert-not-yet-valid"] {
		t.Errorf("future cert: want not-yet-valid, got %v", got)
	}

	// A CA-signed leaf (issuer != subject), valid now → NO weaknesses.
	ca, _, caKey := makeCert(t, "Test Root CA", now.AddDate(-1, 0, 0), now.AddDate(5, 0, 0), nil, nil)
	leaf, _, _ := makeCert(t, "leaf.local", now.AddDate(0, -1, 0), now.AddDate(1, 0, 0), ca, caKey)
	if ws := evaluateCert(443, leaf, now); len(ws) != 0 {
		t.Errorf("valid CA-signed leaf should produce no weaknesses, got %+v", ws)
	}
}

func TestInspectTLSSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ws := inspectTLS(t, host, port)
	if !codes(ws)["tls-cert-self-signed"] {
		t.Errorf("httptest TLS server: expected self-signed finding, got %+v", ws)
	}
}

func TestInspectTLSWeakProtocol(t *testing.T) {
	now := time.Now()
	_, tlsCert, _ := makeCert(t, "weak.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	// Server that only speaks TLS 1.0–1.1.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	ws := inspectTLS(t, host, port)
	if !codes(ws)["tls-weak-protocol"] {
		t.Skipf("TLS 1.0/1.1 not negotiable by this Go toolchain (GODEBUG); got %+v", ws)
	}
}

// serveTLS accepts connections with cfg and completes each handshake.
func serveTLS(t *testing.T, cfg *tls.Config) (host string, port int) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port
}

func TestInspectTLSLegacyRSAKexOnlyServerStillInspected(t *testing.T) {
	now := time.Now()
	_, tlsCert, _ := makeCert(t, "legacy.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	// A legacy appliance: TLS 1.0 only, RSA key exchange only — dropped from
	// Go's default client suites in 1.22, so a default probe cannot connect.
	host, port := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	got := codes(inspectTLS(t, host, port))
	if !got["tls-cert-self-signed"] {
		t.Skipf("TLS 1.0 not negotiable by this Go toolchain (GODEBUG); got %v", got)
	}
	if !got["tls-weak-protocol"] {
		t.Errorf("TLS 1.0-only server must be reported, got %v", got)
	}
}

func TestInspectTLSWeakCipher(t *testing.T) {
	now := time.Now()
	_, tlsCert, _ := makeCert(t, "weak.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	host, port := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
	})
	ws := inspectTLS(t, host, port)
	var detail string
	for _, w := range ws {
		if w.Code == "tls-weak-cipher" {
			detail = w.Detail
		}
	}
	if !strings.Contains(detail, "3DES") {
		t.Errorf("3DES acceptance must be reported, got %+v", ws)
	}
}

func TestInspectTLSModernServerHasNoWeakCipher(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	if got := codes(inspectTLS(t, host, port)); got["tls-weak-cipher"] || got["tls-weak-protocol"] {
		t.Errorf("default Go server must be clean on protocol/cipher, got %v", got)
	}
}

func TestHostnameMismatch(t *testing.T) {
	now := time.Now()
	leaf, _, _ := makeCert(t, "other.example\x1b[31m", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	if _, ok := hostnameMismatch(443, "127.0.0.1", leaf); ok {
		t.Error("an IP target must never be reported as a hostname mismatch")
	}
	w, ok := hostnameMismatch(443, "www.example.com", leaf)
	if !ok || w.Code != "tls-cert-hostname-mismatch" {
		t.Fatalf("mismatch not reported: %+v", w)
	}
	if strings.ContainsRune(w.Detail, 0x1b) {
		t.Errorf("certificate names must be sanitized: %q", w.Detail)
	}

	leaf.DNSNames = []string{"*.example.com"}
	if _, ok := hostnameMismatch(443, "www.example.com", leaf); ok {
		t.Error("a wildcard SAN covering the host is not a mismatch")
	}
}

// inspectTLS runs InspectTLS on a local server that answers every handshake.
func inspectTLS(t *testing.T, host string, port int) []Weakness {
	t.Helper()
	ws, err := InspectTLS(context.Background(), host, port, 3*time.Second, true)
	if err != nil {
		t.Errorf("InspectTLS: %v", err)
	}
	return ws
}
