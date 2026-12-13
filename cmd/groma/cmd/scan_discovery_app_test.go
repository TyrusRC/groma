package cmd

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	embedded "github.com/TyrusRC/groma/checks"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/discovery"
)

// A Grafana whose Server header names nothing must still reach the
// Grafana CVE checks through the app probe's version.
func TestEnrichWithProbesReadsAppVersionForCVEChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/login":
			_, _ = w.Write([]byte("<html><head><title>Grafana</title></head></html>"))
		case "/api/health":
			_, _ = w.Write([]byte(`{"commit":"abc","database":"ok","version":"8.3.0"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	hd := &hostDiscovery{
		portResults:   []discovery.PortResult{{Port: port, Open: true, Checked: true}},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp"}},
	}
	enrichWithProbes(context.Background(), "127.0.0.1", hd)

	if len(hd.observations) != 1 || hd.observations[0].Product != "Grafana" || hd.observations[0].Version != "8.3.0" {
		t.Fatalf("observations = %+v, want Grafana 8.3.0", hd.observations)
	}
	if got := hd.svcCandidates[0].Service; got != "grafana" {
		t.Errorf("credential candidate service = %q, want grafana", got)
	}
	loaded, err := checks.LoadChecksFS(embedded.Examples, "examples")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range checks.Evaluate(loaded, hd.observations) {
		if f.Type == "CVE-2021-43798" {
			found = true
		}
	}
	if !found {
		t.Error("Grafana 8.3.0 must match CVE-2021-43798")
	}
}

// With --no-app-probe (or GROMA_NO_APP_PROBE=1) the app probe must send no
// requests at all; the app fingerprint requests are what it would add.
func TestEnrichWithProbesNoAppProbeSendsNoAppRequests(t *testing.T) {
	for _, tc := range []string{"flag", "env"} {
		t.Run(tc, func(t *testing.T) {
			if tc == "flag" {
				scanNoAppProbe = true
				t.Cleanup(func() { scanNoAppProbe = false })
			} else {
				t.Setenv(envNoAppProbe, "1")
			}
			var appRequests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/health" || r.URL.Path == "/login" {
					appRequests.Add(1)
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()
			port := srv.Listener.Addr().(*net.TCPAddr).Port
			hd := &hostDiscovery{
				portResults:   []discovery.PortResult{{Port: port, Open: true, Checked: true}},
				svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp"}},
			}
			enrichWithProbes(context.Background(), "127.0.0.1", hd)
			if n := appRequests.Load(); n != 0 {
				t.Errorf("app probe sent %d requests, want 0", n)
			}
			for _, o := range hd.observations {
				if o.Product == "Grafana" {
					t.Errorf("unexpected app observation %+v", o)
				}
			}
		})
	}
}
