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

// caSignedLeaf returns a leaf with an RSA key of the given size, signed by
// a fresh 2048-bit CA, so issuer != subject.
func caSignedLeaf(t *testing.T, bits int) *x509.Certificate {
	t.Helper()
	now := time.Now()
	ca, _, caKey := makeCert(t, "Test Root CA", now.AddDate(-1, 0, 0), now.AddDate(5, 0, 0), nil, nil)
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "leaf.local"},
		NotBefore:    now.AddDate(0, -1, 0),
		NotAfter:     now.AddDate(1, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestEvaluateCertWeakKey(t *testing.T) {
	ws := evaluateCert(443, caSignedLeaf(t, 1024), time.Now())
	var detail string
	for _, w := range ws {
		if w.Code == "tls-cert-weak-key" {
			detail = w.Detail
		}
	}
	if !strings.Contains(detail, "RSA 1024-bit") {
		t.Errorf("a 1024-bit RSA key must be reported, got %+v", ws)
	}
	if got := codes(evaluateCert(443, caSignedLeaf(t, 2048), time.Now())); got["tls-cert-weak-key"] {
		t.Errorf("2048-bit RSA is the floor, not weak: %v", got)
	}
}

func TestEvaluateCertWeakSignature(t *testing.T) {
	leaf := caSignedLeaf(t, 2048)
	// The parsed algorithm is what the check reads; Go no longer creates
	// SHA-1 signatures, so set it on an otherwise real CA-signed leaf.
	leaf.SignatureAlgorithm = x509.SHA1WithRSA
	if got := codes(evaluateCert(443, leaf, time.Now())); !got["tls-cert-weak-signature"] {
		t.Errorf("a CA-signed SHA-1 certificate must be reported, got %v", got)
	}

	now := time.Now()
	self, _, _ := makeCert(t, "self.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	self.SignatureAlgorithm = x509.SHA1WithRSA
	if got := codes(evaluateCert(443, self, now)); got["tls-cert-weak-signature"] {
		t.Errorf("a self-issued certificate's own signature is not a finding: %v", got)
	}
}

func TestInspectTLSReportsVersionAndALPN(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var info string
	for _, w := range InspectTLS(context.Background(), host, port, 3*time.Second) {
		if w.Code == "tls-info" {
			info = w.Detail
		}
	}
	for _, want := range []string{"negotiated TLS 1.3", "ALPN h2", "certificate RSA"} {
		if !strings.Contains(info, want) {
			t.Errorf("tls-info %q lacks %q", info, want)
		}
	}
}

func TestInspectTLSALPNNoneWhenNotNegotiated(t *testing.T) {
	now := time.Now()
	_, tlsCert, _ := makeCert(t, "plain.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	host, port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	var info string
	for _, w := range InspectTLS(context.Background(), host, port, 3*time.Second) {
		if w.Code == "tls-info" {
			info = w.Detail
		}
	}
	if !strings.Contains(info, "ALPN none") {
		t.Errorf("tls-info: %q", info)
	}
}
