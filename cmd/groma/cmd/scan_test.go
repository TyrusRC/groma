package cmd

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/discovery"
	"reflect"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestConnectTimeoutForRTT(t *testing.T) {
	cases := []struct {
		name string
		rtt  time.Duration
		want int
	}{
		{"no answer -> conservative", 0, 1500},
		{"localhost-fast -> floor", 300 * time.Microsecond, 1000},
		{"low rtt still floored", 100 * time.Millisecond, 1000},
		{"mid rtt scales 3x", 1 * time.Second, 3000},
		{"slow rtt capped", 2 * time.Second, 4000},
		{"very slow still capped", 10 * time.Second, 4000},
	}
	for _, c := range cases {
		if got := connectTimeoutForRTT(c.rtt); got != c.want {
			t.Errorf("%s: connectTimeoutForRTT(%v)=%d, want %d", c.name, c.rtt, got, c.want)
		}
	}
}

func TestParsePortSpecSingleAndList(t *testing.T) {
	got, err := parsePortSpec("80,443,8080")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{80, 443, 8080}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePortSpecRange(t *testing.T) {
	got, err := parsePortSpec("20-22")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{20, 21, 22}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePortSpecMixed(t *testing.T) {
	got, err := parsePortSpec("22,80-82,443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{22, 80, 81, 82, 443}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePortSpecRejectsOutOfRangeAndMalformed(t *testing.T) {
	for _, bad := range []string{"0", "65536", "100-50", "abc", "1-99999"} {
		if _, err := parsePortSpec(bad); err == nil {
			t.Errorf("parsePortSpec(%q) expected an error, got none", bad)
		}
	}
}

func TestNativePortListDefaultsToFullRange(t *testing.T) {
	old := scanFast
	oldPorts := scanPorts
	defer func() { scanFast, scanPorts = old, oldPorts }()
	scanFast, scanPorts = false, ""

	ports, err := nativePortList()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ports) != 65535 || ports[0] != 1 || ports[len(ports)-1] != 65535 {
		t.Errorf("expected the full 1-65535 range by default, got len=%d first=%d last=%d",
			len(ports), ports[0], ports[len(ports)-1])
	}
}

func TestNativePortListFastModeUsesScannerDefault(t *testing.T) {
	old := scanFast
	oldPorts := scanPorts
	defer func() { scanFast, scanPorts = old, oldPorts }()
	scanFast, scanPorts = true, ""

	ports, err := nativePortList()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ports != nil {
		t.Errorf("expected nil (let discovery.Scanner use its own DefaultPorts), got %v", ports)
	}
}

func TestNativeDialTimeoutOnlyShortensOnEvidence(t *testing.T) {
	def := 3 * time.Second
	cases := []struct {
		name string
		rtt  time.Duration
		want time.Duration
	}{
		{"no measurement keeps default", 0, def},
		{"fast host is shortened to the 1s floor", 20 * time.Millisecond, time.Second},
		{"mid latency gets 3x RTT", 600 * time.Millisecond, 1800 * time.Millisecond},
		{"slow host never exceeds default", 2 * time.Second, def},
	}
	for _, c := range cases {
		if got := nativeDialTimeout(def, c.rtt); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEnrichWithProbesProbesOtherPortsEvenWhenOneIsIdentified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
	}))
	defer srv.Close()
	httpPort := srv.Listener.Addr().(*net.TCPAddr).Port

	hd := &hostDiscovery{
		portResults:  []discovery.PortResult{{Port: 22, Open: true, Checked: true}, {Port: httpPort, Open: true, Checked: true}},
		observations: []checks.Observation{{Host: "127.0.0.1", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "9.6"}},
		svcCandidates: []svcCandidate{
			{Port: 22, Protocol: "tcp", Service: "ssh"},
			{Port: httpPort, Protocol: "tcp", Service: ""},
		},
	}
	enrichWithProbes(context.Background(), "127.0.0.1", hd)

	var gotNginx bool
	for _, o := range hd.observations {
		if o.Port == httpPort && o.Product == "nginx" && o.Version == "1.18.0" {
			gotNginx = true
		}
	}
	if !gotNginx {
		t.Errorf("an identified SSH port must not stop the HTTP port from being probed: %+v", hd.observations)
	}
	if len(hd.observations) != 2 {
		t.Errorf("the already-identified port keeps exactly its own observation: %+v", hd.observations)
	}
}

func TestHasWinRMPortOnlyWhenListenerOpen(t *testing.T) {
	old := scanWinRMPort
	defer func() { scanWinRMPort = old }()
	scanWinRMPort = 0
	open := func(ports ...int) *hostDiscovery {
		hd := &hostDiscovery{}
		for _, p := range ports {
			hd.portResults = append(hd.portResults, discovery.PortResult{Port: p, Open: true})
		}
		return hd
	}
	if hasWinRMPort(open(22, 80)) || !hasWinRMPort(open(5986)) || !hasWinRMPort(open(5985, 443)) {
		t.Error("WinRM audit must run only on hosts with 5985/5986 open")
	}
	scanWinRMPort = 15986
	if hasWinRMPort(open(5986)) || !hasWinRMPort(open(15986)) {
		t.Error("an explicit --winrm-port replaces the defaults")
	}
}

func TestParseCredScopeAndSplit(t *testing.T) {
	nets, err := parseCredScope("10.0.0.0/24, 192.168.1.5")
	if err != nil {
		t.Fatal(err)
	}
	in, out := splitByCredScope([]string{"10.0.0.7", "10.0.1.7", "192.168.1.5", "192.168.1.6", "example.com"}, nets)
	if !reflect.DeepEqual(in, []string{"10.0.0.7", "192.168.1.5"}) {
		t.Errorf("in scope: %v", in)
	}
	if !reflect.DeepEqual(out, []string{"10.0.1.7", "192.168.1.6", "example.com"}) {
		t.Errorf("out of scope (hostnames fail closed): %v", out)
	}
	if _, err := parseCredScope("not-a-cidr"); err == nil {
		t.Error("garbage scope must be rejected")
	}
	if n, err := parseCredScope(""); err != nil || len(n) != 0 {
		t.Errorf("empty scope means none: %v %v", n, err)
	}
}

func TestValidateCredentialPolicyRefusesPasswordWithInsecureHostKey(t *testing.T) {
	oldAudit, oldInsecure := scanSSHAudit, scanSSHInsecureHostKey
	defer func() { scanSSHAudit, scanSSHInsecureHostKey = oldAudit, oldInsecure }()
	scanSSHAudit, scanSSHInsecureHostKey = true, true

	env := map[string]string{"GROMA_SSH_USER": "u", "GROMA_SSH_PASSWORD": "p"}
	getenv := func(k string) string { return env[k] }
	if err := validateCredentialPolicy(1, true, getenv, io.Discard); err == nil {
		t.Error("password auth with host key checking off must be refused")
	}
	env["GROMA_SSH_KEY"] = "/some/key"
	if err := validateCredentialPolicy(1, true, getenv, io.Discard); err != nil {
		t.Errorf("key auth is allowed: %v", err)
	}
}

func TestResolveNVDKeyRejectsFlagAndReadsEnv(t *testing.T) {
	c := &cobra.Command{}
	c.Flags().String("nvd-api-key", "", "")
	t.Setenv("NVD_API_KEY", "envkey")
	if err := resolveNVDKey(c); err != nil || scanNVDKey != "envkey" {
		t.Errorf("env key: %v %q", err, scanNVDKey)
	}
	_ = c.Flags().Set("nvd-api-key", "secret")
	if err := resolveNVDKey(c); err == nil {
		t.Error("the removed flag must be an error")
	}
}

func TestHaruspexIsOptIn(t *testing.T) {
	oldFlag, oldURL, oldNo := scanHaruspex, scanHaruspexURL, scanNoTriage
	defer func() { scanHaruspex, scanHaruspexURL, scanNoTriage = oldFlag, oldURL, oldNo }()
	t.Setenv("GROMA_HARUSPEX", "")
	t.Setenv("GROMA_HARUSPEX_URL", "")
	scanHaruspex, scanHaruspexURL, scanNoTriage = false, "", false
	if haruspexEnabled() {
		t.Error("triage must be off by default")
	}
	scanHaruspex = true
	if !haruspexEnabled() {
		t.Error("--haruspex must enable triage")
	}
	scanNoTriage = true
	if haruspexEnabled() {
		t.Error("--no-triage must win")
	}
}

func TestOpenSSHBannerYieldsSSHCredentialCandidate(t *testing.T) {
	// Regression: the candidate key used to be the lowercased product
	// ("openssh"), which no default-credential checker is registered under,
	// so SSH default-credential checks silently never ran.
	r := discovery.PortResult{Port: 22, Open: true, Checked: true, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"}
	if got := credServiceKey(bannerServiceInfo(r), r.Port); got != "ssh" {
		t.Fatalf("port 22 with an OpenSSH banner: got candidate %q, want ssh", got)
	}
}

func TestCredServiceKey(t *testing.T) {
	cases := []struct {
		name string
		si   *discovery.ServiceInfo
		port int
		want string
	}{
		{"proftpd on 2121", discovery.FingerprintBanner("220 ProFTPD 1.3.5 Server"), 2121, "ftp"},
		{"dropbear on 2222", discovery.FingerprintBanner("SSH-2.0-dropbear_2022.83"), 2222, "ssh"},
		{"postfix", discovery.FingerprintBanner("220 mx ESMTP Postfix"), 25, "smtp"},
		{"unnamed ssh", bannerServiceInfo(discovery.PortResult{Banner: "SSH-2.0-libssh_0.9"}), 2200, "ssh"},
		{"tomcat keeps its app checker", discovery.FingerprintBanner("Server: Apache-Coyote/1.1"), 8080, "tomcat"},
		{"generic http defers to app port", &discovery.ServiceInfo{Product: "Jetty", Service: "http"}, 3000, "grafana"},
		{"generic http on plain port", &discovery.ServiceInfo{Product: "nginx", Service: "http"}, 8081, "http"},
		{"nothing known falls back to port", nil, 6379, "redis"},
		{"no service field falls back to port", &discovery.ServiceInfo{Product: "Mystery"}, 3306, "mysql"},
	}
	for _, c := range cases {
		if got := credServiceKey(c.si, c.port); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestEnrichWithProbesUsesCanonicalServiceForCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache-Coyote/1.1")
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	hd := &hostDiscovery{
		portResults:   []discovery.PortResult{{Port: port, Open: true, Checked: true}},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp", Service: ""}},
	}
	enrichWithProbes(context.Background(), "127.0.0.1", hd)
	if got := hd.svcCandidates[0].Service; got != "tomcat" {
		t.Errorf("probed Tomcat should be a tomcat credential candidate, got %q", got)
	}
}
