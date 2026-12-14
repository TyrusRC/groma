package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

func fnd(host string, port int, typ string, sev core.Severity, kev bool) *core.Finding {
	f := core.NewFinding(typ, sev)
	f.Host, f.Port, f.Protocol, f.KEV, f.Title = host, port, "tcp", kev, typ+" title"
	return f
}

func rep(kevChecked bool, fs ...*core.Finding) *reporting.Report {
	return &reporting.Report{Findings: fs, KEVChecked: kevChecked}
}

func TestBuildSummaryAndShouldNotify(t *testing.T) {
	old := fnd("h", 21, "A", core.SeverityMedium, false)
	oldB := fnd("h", 22, "B", core.SeverityLow, false)
	nowOld := fnd("h", 21, "A", core.SeverityMedium, true) // newly KEV
	newHigh := fnd("h", 80, "C", core.SeverityHigh, false)
	d := reporting.Compare(rep(true, old, oldB), rep(true, nowOld, newHigh))
	s := BuildSummary("id1", []string{"h"}, false, core.Findings{nowOld, newHigh}, d)

	if !s.HasBaseline || s.New != 1 || s.Resolved != 1 || s.NewHighPlus != 1 || s.NewKEV != 1 || s.Counts.Total != 2 || s.Counts.KEV != 1 {
		t.Fatalf("summary: %+v", s)
	}
	if len(s.Top) != 2 || !s.Top[0].KEV || !s.Top[1].New {
		t.Errorf("top order/new flags: %+v", s.Top)
	}

	cases := []struct {
		mode string
		s    Summary
		want bool
	}{
		{"new-high", Summary{NewHighPlus: 1}, true},
		{"new-high", Summary{New: 3}, false},
		{"new-high", Summary{NewKEV: 1}, true},
		{"", Summary{New: 3}, false},
		{"new", Summary{New: 1}, true},
		{"new", Summary{}, false},
		{"always", Summary{}, true},
	}
	for _, c := range cases {
		got, err := ShouldNotify(c.mode, c.s)
		if err != nil || got != c.want {
			t.Errorf("ShouldNotify(%q, %+v) = %v, %v", c.mode, c.s, got, err)
		}
	}
	if _, err := ShouldNotify("bogus", Summary{}); err == nil {
		t.Error("expected error for invalid mode")
	}
}

func TestBuildSummaryNoBaselineAndTopBound(t *testing.T) {
	var fs core.Findings
	for i := 0; i < 25; i++ {
		fs = append(fs, fnd("h", i+1, "T", core.SeverityHigh, false))
	}
	s := BuildSummary("", nil, true, fs, nil)
	if s.HasBaseline || s.New != 25 || s.NewHighPlus != 25 || len(s.Top) != TopFindings || !s.Incomplete {
		t.Errorf("%+v", s)
	}
}

func TestSlackTextEscapes(t *testing.T) {
	f := fnd("h", 1, "T", core.SeverityHigh, false)
	f.Title = "<!channel> evil\nline & <http://x|y>"
	txt := BuildSummary("id", []string{"h"}, false, core.Findings{f}, nil).SlackText()
	if strings.Contains(txt, "<!channel>") || strings.Contains(txt, "<http") || strings.Contains(txt, "evil\nline") {
		t.Errorf("unescaped content: %q", txt)
	}
}

func TestCheckAddr(t *testing.T) {
	cases := []struct {
		ip       string
		loopback bool
		wantErr  bool
	}{
		{"169.254.169.254", true, true},
		{"::ffff:169.254.169.254", true, true},
		{"fd00::1", true, true},
		{"fc12::1", false, true},
		{"fe80::1", true, true},
		{"100.100.100.200", true, true},
		{"0.0.0.0", true, true},
		{"127.0.0.1", false, true},
		{"127.0.0.1", true, false},
		{"::1", true, false},
		{"93.184.216.34", false, false},
		{"10.1.2.3", false, false},
		// IPv6 transition forms that embed a forbidden IPv4 destination.
		{"64:ff9b::a9fe:a9fe", true, true},   // NAT64 -> 169.254.169.254
		{"64:ff9b::7f00:1", true, true},      // NAT64 -> 127.0.0.1
		{"2002:a9fe:a9fe::1", true, true},    // 6to4 -> 169.254.169.254
		{"2002:6464:64c8::", false, true},    // 6to4 -> 100.100.100.200
		{"::169.254.169.254", true, true},    // IPv4-compatible
		{"64:ff9b::5db8:d822", false, false}, // NAT64 -> public 93.184.216.34
		{"2002:5db8:d822::1", false, false},  // 6to4 -> public
	}
	for _, c := range cases {
		err := checkAddr(netip.MustParseAddr(c.ip), c.loopback)
		if (err != nil) != c.wantErr {
			t.Errorf("checkAddr(%s, loopback=%v) err=%v", c.ip, c.loopback, err)
		}
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		o       Options
		wantErr bool
	}{
		{Options{URL: "https://example.com/hook"}, false},
		{Options{URL: "http://example.com/hook"}, true},
		{Options{URL: "http://example.com/hook", AllowInsecureHTTP: true}, false},
		{Options{URL: "http://127.0.0.1:9/hook"}, false},
		{Options{URL: "http://localhost/hook"}, false},
		{Options{URL: "ftp://example.com"}, true},
		{Options{URL: "not a url"}, true},
		{Options{URL: "https://example.com", Format: "xml"}, true},
	}
	for _, c := range cases {
		if err := c.o.Validate(); (err != nil) != c.wantErr {
			t.Errorf("Validate(%+v) = %v", c.o, err)
		}
	}
}

func TestRedactURL(t *testing.T) {
	if got := RedactURL("https://hooks.example.com/services/T000/B000/SECRET?x=1"); got != "https://hooks.example.com" {
		t.Errorf("RedactURL = %q", got)
	}
}

func TestSendSignedGenericPayload(t *testing.T) {
	var gotBody []byte
	var gotSig, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig, gotCT = r.Header.Get(SignatureHeader), r.Header.Get("Content-Type")
	}))
	defer srv.Close()

	s := BuildSummary("id1", []string{"h"}, false, core.Findings{fnd("h", 1, "T", core.SeverityHigh, true)}, nil)
	if err := Send(context.Background(), Options{URL: srv.URL + "/hook", Secret: "s3cret"}, s); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(gotBody)
	if gotSig != "sha256="+hex.EncodeToString(mac.Sum(nil)) || gotCT != "application/json" {
		t.Errorf("sig=%q ct=%q", gotSig, gotCT)
	}
	var back Summary
	if err := json.Unmarshal(gotBody, &back); err != nil || back.ScanID != "id1" || back.Counts.KEV != 1 {
		t.Errorf("payload: %s (%v)", gotBody, err)
	}
}

func TestSendSlackAndNoSignatureWithoutSecret(t *testing.T) {
	var body map[string]string
	var sig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		sig = r.Header.Get(SignatureHeader)
	}))
	defer srv.Close()
	if err := Send(context.Background(), Options{URL: srv.URL, Format: "slack"}, Summary{Tool: "groma", Top: []Top{}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body["text"], "groma scan") || sig != "" {
		t.Errorf("body=%v sig=%q", body, sig)
	}
}

func TestSendHTTPSWithTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	o := Options{URL: srv.URL, tlsConfig: &tls.Config{RootCAs: pool}}
	if err := Send(context.Background(), o, Summary{}); err != nil {
		t.Fatal(err)
	}
	// Without trusting the test CA, certificate verification must fail.
	if err := Send(context.Background(), Options{URL: srv.URL}, Summary{}); err == nil {
		t.Error("expected TLS verification failure")
	}
}

func TestSendNon2xxAndRedactedErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		io.WriteString(w, strings.Repeat("x", 1<<20))
	}))
	defer srv.Close()
	err := Send(context.Background(), Options{URL: srv.URL + "/services/SECRETTOKEN"}, Summary{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("err = %v", err)
	}
}

func TestSendBlocksMetadataAndRebinding(t *testing.T) {
	cases := map[string][]string{
		"metadata": {"169.254.169.254"},
		"ula":      {"fd00::5"},
		"loopback": {"127.0.0.1"}, // public-looking name resolving to loopback
		"mixed":    {"169.254.169.254", "fd00::5"},
	}
	for name, addrs := range cases {
		o := Options{URL: "https://hook.example.test/x", lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}}
		err := Send(context.Background(), o, Summary{})
		if err == nil || !strings.Contains(err.Error(), "refused") && !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s: expected SSRF refusal, got %v", name, err)
		}
	}
	// Literal metadata IP is refused too.
	if err := Send(context.Background(), Options{URL: "http://169.254.169.254/latest", AllowInsecureHTTP: true}, Summary{}); err == nil {
		t.Error("literal metadata address must be refused")
	}
}

func TestRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed cross-host redirect") }))
	defer other.Close()
	hits := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
		case "/final":
			hits++
		case "/cross":
			// Different port on the same IP counts as a different host.
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()

	if err := Send(context.Background(), Options{URL: srv.URL + "/same"}, Summary{}); err != nil || hits != 1 {
		t.Errorf("same-host redirect: err=%v hits=%d", err, hits)
	}
	for _, p := range []string{"/cross", "/meta"} {
		if err := Send(context.Background(), Options{URL: srv.URL + p}, Summary{}); err == nil {
			t.Errorf("%s: redirect should be refused", p)
		}
	}
}

func TestSendTimeoutHonoursContext(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := Send(ctx, Options{URL: srv.URL}, Summary{}); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("err=%v elapsed=%v", err, time.Since(start))
	}
}

func TestSeverityEscalationTriggersNewHigh(t *testing.T) {
	mk := func(sev core.Severity) *core.Finding {
		f := core.NewFinding("weak_tls", sev)
		f.Host, f.Port, f.Protocol = "10.0.0.1", 443, "tcp"
		return f
	}
	prev := &reporting.Report{Tool: "groma", Findings: core.Findings{mk(core.SeverityMedium)}}
	next := &reporting.Report{Tool: "groma", Findings: core.Findings{mk(core.SeverityCritical)}}
	d := reporting.Compare(prev, next)
	s := BuildSummary("id", []string{"10.0.0.1"}, false, next.Findings, d)
	if ok, err := ShouldNotify(OnNewHigh, s); err != nil || !ok {
		t.Fatalf("medium->critical escalation must fire new-high (summary %+v)", s)
	}
}
