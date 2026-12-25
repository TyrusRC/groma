package checks

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	embedded "github.com/TyrusRC/groma/checks"
	"github.com/TyrusRC/groma/internal/discovery"
)

const probeHeader = "id: P-1\ninfo:\n  name: p\n  severity: high\n  safe: true\n"

const okProbe = probeHeader + `probe:
  ports: [8080]
  send: "GET / HTTP/1.0\r\nHost: {{Hostname}}\r\n\r\n"
  matchers:
    - type: status
      status: [200]
    - type: word
      words: ["hello"]
`

func TestParseProbeCheckRejects(t *testing.T) {
	matchers := "  matchers:\n    - type: word\n      words: [x]\n"
	cases := map[string]string{
		"not declared safe":      "id: P-1\ninfo:\n  name: p\n  severity: high\nprobe:\n  ports: [1]\n" + matchers,
		"declared unsafe":        "id: P-1\ninfo:\n  name: p\n  severity: high\n  safe: false\nprobe:\n  ports: [1]\n" + matchers,
		"no targets":             probeHeader + "probe:\n" + matchers,
		"bad port":               probeHeader + "probe:\n  ports: [70000]\n" + matchers,
		"http POST":              probeHeader + "probe:\n  ports: [1]\n  send: \"POST /x HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\"\n" + matchers,
		"http DELETE":            probeHeader + "probe:\n  ports: [1]\n  send: \"DELETE /x HTTP/1.0\\r\\n\\r\\n\"\n" + matchers,
		"redis flushall":         probeHeader + "probe:\n  ports: [1]\n  send: \"FLUSHALL\\r\\n\"\n" + matchers,
		"redis config set":       probeHeader + "probe:\n  ports: [1]\n  send: \"CONFIG SET dir /tmp\\r\\n\"\n" + matchers,
		"memcached set":          probeHeader + "probe:\n  ports: [1]\n  send: \"set k 0 0 1\\r\\nx\\r\\n\"\n" + matchers,
		"hex flushall":           probeHeader + "probe:\n  ports: [1]\n  send_hex: \"464c555348414c4c0d0a\"\n" + matchers,
		"send and send_hex":      probeHeader + "probe:\n  ports: [1]\n  send: a\n  send_hex: \"61\"\n" + matchers,
		"bad hex":                probeHeader + "probe:\n  ports: [1]\n  send_hex: \"zz\"\n" + matchers,
		"unknown placeholder":    probeHeader + "probe:\n  ports: [1]\n  send: \"{{BaseURL}}\"\n" + matchers,
		"read_bytes too big":     probeHeader + "probe:\n  ports: [1]\n  read_bytes: 1000000\n" + matchers,
		"timeout too long":       probeHeader + "probe:\n  ports: [1]\n  timeout: 5m\n" + matchers,
		"timeout not a duration": probeHeader + "probe:\n  ports: [1]\n  timeout: soon\n" + matchers,
		"no matchers":            probeHeader + "probe:\n  ports: [1]\n",
		"bad matcher type":       probeHeader + "probe:\n  ports: [1]\n  matchers:\n    - type: dsl\n      words: [x]\n",
		"mixed matcher values":   probeHeader + "probe:\n  ports: [1]\n  matchers:\n    - type: word\n      words: [x]\n      regex: [y]\n",
		"empty matcher":          probeHeader + "probe:\n  ports: [1]\n  matchers:\n    - type: regex\n",
		"bad regex":              probeHeader + "probe:\n  ports: [1]\n  matchers:\n    - type: regex\n      regex: [\"(\"]\n",
		"bad status":             probeHeader + "probe:\n  ports: [1]\n  matchers:\n    - type: status\n      status: [42]\n",
		"bad condition":          probeHeader + "probe:\n  ports: [1]\n  matchers-condition: xor\n" + matchers,
		"unknown probe key":      probeHeader + "probe:\n  ports: [1]\n  method: GET\n" + matchers,
		"version without product": probeHeader + "service:\n  affected:\n    - fixed: \"2.0\"\nprobe:\n  ports: [1]\n" +
			matchers,
	}
	for name, doc := range cases {
		if _, err := parseCheck([]byte(doc)); err == nil {
			t.Errorf("%s: expected a load error, got none", name)
		}
	}
}

func TestParseProbeCheckAccepts(t *testing.T) {
	c, err := parseCheck([]byte(okProbe))
	if err != nil {
		t.Fatalf("unexpected load error: %v", err)
	}
	p := c.Probe
	if p.ReadBytes != DefaultProbeReadBytes || p.timeout != DefaultProbeTimeout || p.MatchersCondition != "and" {
		t.Errorf("defaults not applied: read_bytes=%d timeout=%s cond=%q", p.ReadBytes, p.timeout, p.MatchersCondition)
	}
	// A path that merely contains a denylisted word is not a state change:
	// only the HTTP method decides that.
	doc := probeHeader + "probe:\n  ports: [1]\n  send: \"GET /api/set/delete HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\"\n  matchers:\n    - type: word\n      words: [x]\n"
	if _, err := parseCheck([]byte(doc)); err != nil {
		t.Errorf("GET with a word like 'delete' in the path must load: %v", err)
	}
}

func TestProbeCheckNeverMatchesPassively(t *testing.T) {
	c, err := parseCheck([]byte(probeHeader + "service:\n  product: nginx\nprobe:\n  ports: [80]\n  matchers:\n    - type: word\n      words: [x]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := Evaluate([]*Check{c}, []Observation{{Host: "h", Port: 80, Product: "nginx"}}); len(got) != 0 {
		t.Fatalf("a probe check must not fire from Evaluate, got %d finding(s)", len(got))
	}
}

// fakeService answers one connection per dial over net.Pipe (no sockets):
// it reads the request, records it, then writes reply and closes.
type fakeService struct {
	mu     sync.Mutex
	dials  []string
	reqs   [][]byte
	reply  func(req []byte) []byte
	silent bool
}

func (f *fakeService) dial(_ context.Context, addr string, _ time.Duration) (net.Conn, error) {
	client, server := net.Pipe()
	f.mu.Lock()
	f.dials = append(f.dials, addr)
	f.mu.Unlock()
	go func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := server.Read(buf)
		req := append([]byte{}, buf[:n]...)
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.mu.Unlock()
		if f.silent {
			return
		}
		_, _ = server.Write(f.reply(req))
	}()
	return client, nil
}

func withFakeDial(t *testing.T, f *fakeService) {
	t.Helper()
	prev := probeDial
	probeDial = f.dial
	t.Cleanup(func() { probeDial = prev })
}

func TestRunProbesMatchesAndRendersPayload(t *testing.T) {
	c, err := parseCheck([]byte(okProbe))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeService{reply: func([]byte) []byte { return []byte("HTTP/1.1 200 OK\r\n\r\nhello world") }}
	withFakeDial(t, fake)

	targets := []ProbeTarget{{Port: 8080}, {Port: 9090}}
	got := RunProbes(context.Background(), "10.0.0.5", targets, nil, []*Check{c})
	if len(got) != 1 {
		t.Fatalf("expected one finding (port 8080 only), got %d", len(got))
	}
	f := got[0]
	if f.Type != "P-1" || f.Port != 8080 || f.Host != "10.0.0.5" || !strings.Contains(f.Evidence, "status 200") {
		t.Errorf("unexpected finding: %+v", f)
	}
	if len(fake.dials) != 1 || fake.dials[0] != "10.0.0.5:8080" {
		t.Errorf("expected exactly one dial to 10.0.0.5:8080, got %v", fake.dials)
	}
	if want := "Host: 10.0.0.5:8080\r\n"; !bytes.Contains(fake.reqs[0], []byte(want)) {
		t.Errorf("payload not rendered: %q", fake.reqs[0])
	}
}

func TestRunProbesNoFindingOnMismatchOrSilence(t *testing.T) {
	c, err := parseCheck([]byte(okProbe))
	if err != nil {
		t.Fatal(err)
	}
	withFakeDial(t, &fakeService{reply: func([]byte) []byte { return []byte("HTTP/1.1 401 Unauthorized\r\n\r\nhello") }})
	if got := RunProbes(context.Background(), "h", []ProbeTarget{{Port: 8080}}, nil, []*Check{c}); len(got) != 0 {
		t.Errorf("a 401 must not satisfy status: [200], got %d finding(s)", len(got))
	}
	withFakeDial(t, &fakeService{silent: true})
	if got := RunProbes(context.Background(), "h", []ProbeTarget{{Port: 8080}}, nil, []*Check{c}); len(got) != 0 {
		t.Errorf("a silent service must not be a finding, got %d", len(got))
	}
}

func TestRunProbesRefusesInjectableHost(t *testing.T) {
	c, err := parseCheck([]byte(okProbe))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeService{reply: func([]byte) []byte { return []byte("HTTP/1.1 200 OK\r\n\r\nhello") }}
	withFakeDial(t, fake)
	RunProbes(context.Background(), "a\r\nX-Evil: 1", []ProbeTarget{{Port: 8080}}, nil, []*Check{c})
	if len(fake.dials) != 0 {
		t.Error("a host with CR/LF must never be dialed or templated into a payload")
	}
}

func TestRunProbesServiceSelectorAndProbeMustBothHold(t *testing.T) {
	doc := probeHeader + `service:
  product: Redis
  affected:
    - fixed: "7.0.0"
probe:
  services: [redis]
  send: "INFO server\r\n"
  matchers:
    - type: word
      words: ["redis_version:"]
`
	c, err := parseCheck([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeService{reply: func([]byte) []byte { return []byte("$20\r\nredis_version:6.2.1\r\n") }}
	withFakeDial(t, fake)
	targets := []ProbeTarget{{Port: 6379, Service: "redis"}, {Port: 6380, Service: "redis"}, {Port: 7000}}
	obs := []Observation{
		{Port: 6379, Protocol: "tcp", Product: "Redis", Version: "6.2.1"},
		{Port: 6380, Protocol: "tcp", Product: "Redis", Version: "7.2.0"}, // out of range
		{Port: 7000, Protocol: "tcp", Product: "Redis", Version: "6.0.0"}, // not a listed service
	}
	got := RunProbes(context.Background(), "h", targets, obs, []*Check{c})
	if len(got) != 1 || got[0].Port != 6379 || got[0].Version != "6.2.1" {
		t.Fatalf("expected one finding on 6379 carrying the observed version, got %+v", got)
	}
	if len(fake.dials) != 1 {
		t.Errorf("ports failing the selector must not be probed, dials=%v", fake.dials)
	}
}

func TestMatcherSemantics(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nAlpha beta")
	cases := []struct {
		name string
		m    Matcher
		want bool
	}{
		{"word or", Matcher{Type: "word", Words: []string{"nope", "Alpha"}}, true},
		{"word and", Matcher{Type: "word", Words: []string{"nope", "Alpha"}, Condition: "and"}, false},
		{"word case-insensitive", Matcher{Type: "word", Words: []string{"ALPHA"}, CaseInsensitive: true}, true},
		{"word case-sensitive", Matcher{Type: "word", Words: []string{"ALPHA"}}, false},
		{"negative", Matcher{Type: "word", Words: []string{"error"}, Negative: true}, true},
		{"regex", Matcher{Type: "regex", Regex: []string{`Server: \w+`}}, true},
		{"status", Matcher{Type: "status", Status: []int{200, 204}}, true},
		{"status miss", Matcher{Type: "status", Status: []int{401}}, false},
	}
	for _, tc := range cases {
		m := tc.m
		if err := m.validate(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got, _ := m.match(resp); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if ok, _ := (&Matcher{Type: "status", Status: []int{200}, Condition: "or"}).match([]byte("not http")); ok {
		t.Error("a non-HTTP response has no status")
	}
}

func TestReadBoundedStopsAtLimitAndDelimiter(t *testing.T) {
	data := strings.Repeat("a", 100) + "END" + strings.Repeat("b", 100)
	got, err := readBounded(strings.NewReader(data), 50, nil)
	if err != nil || len(got) != 50 {
		t.Fatalf("limit: got %d bytes, err %v", len(got), err)
	}
	got, err = readBounded(iotestOneByte(data), 1000, []byte("END"))
	if err != nil || !bytes.HasSuffix(got, []byte("END")) {
		t.Fatalf("read_until: got %q, err %v", got, err)
	}
}

// iotestOneByte returns a reader that yields one byte per Read, so the
// delimiter test proves reading stops right after it.
func iotestOneByte(s string) io.Reader {
	return &oneByteReader{r: strings.NewReader(s)}
}

type oneByteReader struct{ r io.Reader }

func (o *oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

// TestRunProbesOverTLSWithPacing exercises the real DialTCP path (paced by
// ctx) against a loopback TLS server.
func TestRunProbesOverTLSWithPacing(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/status" {
			http.Error(w, "no", http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"healthy":true}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	doc := probeHeader + "probe:\n  ports: [" + portStr + "]\n  tls: true\n  timeout: 3s\n" +
		"  send: \"GET /status HTTP/1.0\\r\\nHost: {{Hostname}}\\r\\n\\r\\n\"\n" +
		"  matchers:\n    - type: status\n      status: [200]\n    - type: word\n      words: ['\"healthy\":true']\n"
	c, err := parseCheck([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{}, 1)
	ctx := discovery.WithPacing(context.Background(), nil, gate)
	got := RunProbes(ctx, host, []ProbeTarget{{Port: port}}, nil, []*Check{c})
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "/tls") {
		t.Fatalf("expected one TLS probe finding, got %+v", got)
	}
	if len(gate) != 0 {
		t.Error("the probe must release its pacing gate slot when done")
	}
}

// Every bundled probe check must fire on its documented positive response
// and stay silent on an auth-protected one.
func TestBundledProbeChecks(t *testing.T) {
	loaded, err := LoadChecksFS(embedded.Examples, "examples")
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*Check{}
	for _, c := range loaded {
		if c.Probe != nil {
			byID[c.ID] = c
		}
	}
	httpOK := func(body string) string { return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body }
	denied := "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\n\r\nUnauthorized"
	cases := []struct {
		id, positive, negative, wantInRequest string
		port                                  int
	}{
		{"groma-docker-api-unauth", httpOK(`{"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12","GoVersion":"go1.20.10","Os":"linux"}`), denied, "GET /version ", 2375},
		{"groma-kubelet-readonly-port", httpOK(`{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[]}`), denied, "GET /pods ", 10255},
		{"groma-hadoop-yarn-rm-unauth", httpOK(`{"clusterInfo":{"id":1,"state":"STARTED","resourceManagerVersion":"3.3.6"}}`), denied, "GET /ws/v1/cluster/info ", 8088},
		{"groma-etcd-plaintext-client-api", httpOK(`{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}`), "\x15\x03\x01\x00\x02\x02\x46", "GET /version ", 2379},
		{"groma-zookeeper-unauth-srvr", "Zookeeper version: 3.8.3-6ad6d364, built on 2023-10-05 10:34 UTC\nLatency min/avg/max: 0/0.0/0\nMode: standalone\nNode count: 5\n", "", "srvr", 2181},
		{"groma-solr-admin-unauth", httpOK(`{"responseHeader":{"status":0},"lucene":{"solr-spec-version":"9.4.0"}}`), denied, "GET /solr/admin/info/system", 8983},
		{"groma-kubelet-anonymous-api", httpOK(`{"kind":"PodList","apiVersion":"v1","items":[]}`), denied, "GET /pods ", 10250},
		{"groma-kubernetes-anonymous-list", httpOK(`{"kind": "NamespaceList","apiVersion":"v1","items":[]}`), "HTTP/1.1 403 Forbidden\r\n\r\n{\"kind\":\"Status\"}", "GET /api/v1/namespaces?limit=1 ", 6443},
	}
	if len(byID) != len(cases) {
		t.Errorf("bundled probe checks: %d loaded, %d covered by this test", len(byID), len(cases))
	}
	for _, tc := range cases {
		c := byID[tc.id]
		if c == nil {
			t.Errorf("bundled probe check %s not found", tc.id)
			continue
		}
		if !c.Info.Safe {
			t.Errorf("%s: must be declared safe", tc.id)
		}
		// The fake connection cannot do a handshake: note which checks use
		// TLS, then exercise request and matchers over it in cleartext.
		if wantTLS := tc.port == 10250 || tc.port == 6443; c.Probe.TLS != wantTLS {
			t.Errorf("%s: tls = %v, want %v", tc.id, c.Probe.TLS, wantTLS)
		}
		c.Probe.TLS = false
		for _, variant := range []struct {
			reply string
			want  int
		}{{tc.positive, 1}, {tc.negative, 0}} {
			reply := variant.reply
			fake := &fakeService{reply: func([]byte) []byte { return []byte(reply) }, silent: reply == ""}
			withFakeDial(t, fake)
			got := RunProbes(context.Background(), "192.0.2.1", []ProbeTarget{{Port: tc.port}}, nil, []*Check{c})
			if len(got) != variant.want {
				t.Errorf("%s: reply %.40q: %d finding(s), want %d", tc.id, reply, len(got), variant.want)
			}
			if len(fake.reqs) != 1 || !bytes.HasPrefix(fake.reqs[0], []byte(tc.wantInRequest)) {
				t.Errorf("%s: unexpected request %q", tc.id, fake.reqs)
			}
		}
	}
}

func TestProbeTargetsFromPorts(t *testing.T) {
	results := []discovery.PortResult{{Port: 2375, Open: true}, {Port: 22, Open: false}, {Port: 6379, Open: true}, {Port: 2375, Open: true}}
	got := ProbeTargetsFromPorts(results, map[int]string{6379: "Redis"})
	want := []ProbeTarget{{Port: 2375, Service: "docker"}, {Port: 6379, Service: "redis"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
