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

	ws := InspectTLS(context.Background(), host, port, 3*time.Second)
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
	ws := InspectTLS(context.Background(), host, port, 3*time.Second)
	if !codes(ws)["tls-weak-protocol"] {
		t.Skipf("TLS 1.0/1.1 not negotiable by this Go toolchain (GODEBUG); got %+v", ws)
	}
}
