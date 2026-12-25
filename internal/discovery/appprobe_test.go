package discovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// appCase is one shipped signature exercised against an in-memory server
// that answers the way the real application does.
type appCase struct {
	sig     string
	si      ServiceInfo // what the service probes identified
	banner  string
	routes  map[string]func(w http.ResponseWriter)
	product string
	version string
}

func jsonRoute(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func htmlRoute(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

var generic = ServiceInfo{Product: "http", Service: "http"}

var appCases = []appCase{
	{
		sig: "jenkins", si: ServiceInfo{Product: "Jetty", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/": func(w http.ResponseWriter) {
				w.Header().Set("X-Jenkins", "2.426.2")
				w.WriteHeader(http.StatusForbidden)
			},
		},
		product: "Jenkins", version: "2.426.2",
	},
	{
		sig: "elasticsearch", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/": jsonRoute(200, `{"name":"n1","cluster_name":"c","version":{"number":"7.17.9","build_flavor":"default","lucene_version":"8.11.1"},"tagline":"You Know, for Search"}`),
		},
		product: "Elasticsearch", version: "7.17.9",
	},
	{
		sig: "kibana", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/": func(w http.ResponseWriter) {
				w.Header().Set("kbn-name", "kibana")
				w.WriteHeader(http.StatusOK)
			},
			"/api/status": jsonRoute(200, `{"name":"kibana","version":{"number":"6.4.2","build_hash":"x"},"status":{"overall":{"state":"green"}}}`),
		},
		product: "Kibana", version: "6.4.2",
	},
	{
		sig: "grafana", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/": func(w http.ResponseWriter) {
				w.Header().Set("Location", "/login")
				w.WriteHeader(http.StatusFound)
			},
			"/login":      htmlRoute(200, "<html><head><title>Grafana</title></head></html>"),
			"/api/health": jsonRoute(200, `{"commit":"abc","database":"ok","version":"8.3.0"}`),
		},
		product: "Grafana", version: "8.3.0",
	},
	{
		sig: "gitea", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/": func(w http.ResponseWriter) {
				w.Header().Set("Set-Cookie", "i_like_gitea=abc; Path=/; HttpOnly")
				w.WriteHeader(200)
			},
			"/api/v1/version": jsonRoute(200, `{"version":"1.16.6"}`),
		},
		product: "Gitea", version: "1.16.6",
	},
	{
		sig: "prometheus", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/":                        htmlRoute(200, "<title>Prometheus Time Series Collection and Processing Server</title>"),
			"/api/v1/status/buildinfo": jsonRoute(200, `{"status":"success","data":{"version":"2.45.0","revision":"8ef767e","branch":"HEAD","buildUser":"root","buildDate":"20230623","goVersion":"go1.20.5"}}`),
		},
		product: "Prometheus", version: "2.45.0",
	},
	{
		sig: "consul", si: ServiceInfo{Product: "consul", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":              htmlRoute(200, ""),
			"/v1/agent/self": jsonRoute(200, `{"Config":{"Datacenter":"dc1","NodeName":"n","Version":"1.16.1"},"Member":{}}`),
		},
		product: "Consul", version: "1.16.1",
	},
	{
		sig: "vault", si: ServiceInfo{Product: "vault", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":              htmlRoute(200, ""),
			"/v1/sys/health": jsonRoute(503, `{"initialized":true,"sealed":true,"standby":true,"version":"1.14.1+ent","cluster_name":"x"}`),
		},
		product: "Vault", version: "1.14.1+ent",
	},
	{
		sig: "etcd", si: ServiceInfo{Product: "etcd", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":        htmlRoute(404, "404 page not found"),
			"/version": jsonRoute(200, `{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}`),
		},
		product: "etcd", version: "3.5.9",
	},
	{
		sig: "kubernetes", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/":        jsonRoute(403, `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","reason":"Forbidden","code":403}`),
			"/version": jsonRoute(200, `{"major":"1","minor":"27","gitVersion":"v1.27.3+k3s1","gitCommit":"x","platform":"linux/amd64"}`),
		},
		product: "Kubernetes", version: "1.27.3+k3s1",
	},
	{
		sig: "docker", si: ServiceInfo{Product: "Docker", Service: "docker"}, banner: "Server: Docker/24.0.5 (linux)",
		routes: map[string]func(http.ResponseWriter){
			"/":        jsonRoute(404, `{"message":"page not found"}`),
			"/version": jsonRoute(200, `{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"24.0.5"}],"Version":"24.0.5","ApiVersion":"1.43"}`),
		},
		product: "Docker", version: "24.0.5",
	},
	{
		sig: "sonarqube", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/":                   htmlRoute(200, "<html><head><title>SonarQube</title></head></html>"),
			"/api/server/version": htmlRoute(200, "9.9.1.69595"),
		},
		product: "SonarQube", version: "9.9.1.69595",
	},
	{
		sig: "argocd", si: generic,
		routes: map[string]func(http.ResponseWriter){
			"/":            htmlRoute(200, "<html><head><title>Argo CD</title></head></html>"),
			"/api/version": jsonRoute(200, `{"Version":"v2.8.4+c279299","BuildDate":"2023-09-13"}`),
		},
		product: "Argo CD", version: "2.8.4",
	},
	{
		sig: "tomcat", si: ServiceInfo{Product: "Tomcat", Service: "tomcat"}, banner: "Server: Apache-Coyote/1.1",
		routes: map[string]func(http.ResponseWriter){
			"/": htmlRoute(404, `<!doctype html><html><body><h1>HTTP Status 404 – Not Found</h1><hr class="line" /><h3>Apache Tomcat/9.0.97</h3></body></html>`),
		},
		product: "Tomcat", version: "9.0.97",
	},
	{
		sig: "opensearch", si: ServiceInfo{Product: "elasticsearch", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/": jsonRoute(200, `{"version":{"distribution":"opensearch","number":"2.11.0"},"tagline":"The OpenSearch Project: https://opensearch.org/"}`),
		},
		product: "OpenSearch", version: "2.11.0",
	},
	{
		sig: "solr", si: ServiceInfo{Product: "solr", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":                       htmlRoute(200, ""),
			"/solr/admin/info/system": jsonRoute(200, `{"lucene":{"solr-spec-version":"9.4.1","lucene-spec-version":"9.8.0"}}`),
		},
		product: "Solr", version: "9.4.1",
	},
	{
		sig: "loki", si: ServiceInfo{Product: "loki", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":                             htmlRoute(200, ""),
			"/loki/api/v1/status/buildinfo": jsonRoute(200, `{"version":"2.9.4","revision":"x","goVersion":"go1.21"}`),
		},
		product: "Loki", version: "2.9.4",
	},
	{
		sig: "alertmanager", si: ServiceInfo{Product: "alertmanager", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":              htmlRoute(200, ""),
			"/api/v2/status": jsonRoute(200, `{"cluster":{},"versionInfo":{"version":"0.26.0"}}`),
		},
		product: "Alertmanager", version: "0.26.0",
	},
	{
		sig: "nats-monitoring", si: ServiceInfo{Product: "nats", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":     htmlRoute(200, ""),
			"/varz": jsonRoute(200, `{"server_id":"x","version":"2.10.7","max_payload":1048576}`),
		},
		product: "NATS Server", version: "2.10.7",
	},
	{
		sig: "traefik", si: ServiceInfo{Product: "traefik", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":            htmlRoute(200, ""),
			"/api/version": jsonRoute(200, `{"Version":"2.10.5","Codename":"x"}`),
		},
		product: "Traefik", version: "2.10.5",
	},
	{
		sig: "jupyter", si: ServiceInfo{Product: "jupyter", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":    htmlRoute(200, "<title>Jupyter Server</title>"),
			"/api": jsonRoute(200, `{"version":"2.12.0"}`),
		},
		product: "Jupyter Server", version: "2.12.0",
	},
	{
		sig: "neo4j", si: ServiceInfo{Product: "neo4j", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/": jsonRoute(200, `{"neo4j_version":"5.15.0","neo4j_edition":"community"}`),
		},
		product: "Neo4j", version: "5.15.0",
	},
	{
		sig: "couchbase", si: ServiceInfo{Product: "couchbase", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":      htmlRoute(200, ""),
			"/pools": jsonRoute(200, `{"isAdminCreds":false,"implementationVersion":"7.2.3-6705-enterprise"}`),
		},
		product: "Couchbase Server", version: "7.2.3",
	},
	{
		sig: "flink", si: ServiceInfo{Product: "flink", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":       htmlRoute(200, ""),
			"/config": jsonRoute(200, `{"flink-version":"1.17.1","flink-revision":"x"}`),
		},
		product: "Apache Flink", version: "1.17.1",
	},
	{
		sig: "kafka-connect", si: ServiceInfo{Product: "kafka", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/": jsonRoute(200, `{"version":"3.6.1","commit":"x","kafka_cluster_id":"y"}`),
		},
		product: "Apache Kafka", version: "3.6.1",
	},
	{
		sig: "portainer", si: ServiceInfo{Product: "portainer", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":           htmlRoute(200, ""),
			"/api/status": jsonRoute(200, `{"Version":"2.19.4","InstanceID":"x"}`),
		},
		product: "Portainer", version: "2.19.4",
	},
	{
		sig: "rancher", si: ServiceInfo{Product: "rancher", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":               htmlRoute(200, ""),
			"/rancherversion": jsonRoute(200, `{"Version":"v2.8.0","GitCommit":"x"}`),
		},
		product: "Rancher", version: "2.8.0",
	},
	{
		sig: "hadoop-yarn", si: ServiceInfo{Product: "hadoop", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":                   htmlRoute(200, ""),
			"/ws/v1/cluster/info": jsonRoute(200, `{"clusterInfo":{"hadoopVersion":"3.3.6","resourceManagerVersion":"3.3.6"}}`),
		},
		product: "Apache Hadoop", version: "3.3.6",
	},
	{
		sig: "weaviate", si: ServiceInfo{Product: "weaviate", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":        htmlRoute(200, ""),
			"/v1/meta": jsonRoute(200, `{"hostname":"x","modules":{},"version":"1.23.0"}`),
		},
		product: "Weaviate", version: "1.23.0",
	},
	{
		sig: "ollama", si: ServiceInfo{Product: "ollama", Service: "http"},
		routes: map[string]func(http.ResponseWriter){
			"/":            htmlRoute(200, "Ollama is running"),
			"/api/version": jsonRoute(200, `{"version":"0.1.20"}`),
		},
		product: "Ollama", version: "0.1.20",
	},
}

// appServer serves routes (404 elsewhere) and counts requests; it fails
// the test if a credential is ever sent.
func appServer(t *testing.T, routes map[string]func(http.ResponseWriter), hits *int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(hits, 1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("app probe sent credentials to %s", r.URL.Path)
		}
		if r.Method != http.MethodGet {
			t.Errorf("app probe used %s", r.Method)
		}
		if h, ok := routes[r.URL.Path]; ok {
			h(w)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func serverPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func runApp(t *testing.T, srv *httptest.Server, si ServiceInfo, banner string) map[int]*ServiceInfo {
	t.Helper()
	port := serverPort(t, srv)
	results := []PortResult{{Port: port, Open: true, Banner: banner}}
	services := map[int]*ServiceInfo{port: &si}
	ProbeApps(context.Background(), "127.0.0.1", results, services)
	return services
}

func TestProbeAppsShippedSignatures(t *testing.T) {
	for _, tc := range appCases {
		t.Run(tc.sig, func(t *testing.T) {
			var hits int64
			srv := appServer(t, tc.routes, &hits)
			defer srv.Close()
			got := runApp(t, srv, tc.si, tc.banner)[serverPort(t, srv)]
			if got == nil || got.Product != tc.product || got.Version != tc.version {
				t.Fatalf("got %+v, want %s %s", got, tc.product, tc.version)
			}
			if len(got.CPEs) != 1 || !strings.HasPrefix(got.CPEs[0], "cpe:/a:") {
				t.Errorf("CPE not set from the signature: %v", got.CPEs)
			}
			if n := atomic.LoadInt64(&hits); n > maxAppRequestsPerPort {
				t.Errorf("%d requests sent, budget is %d", n, maxAppRequestsPerPort)
			}
		})
	}
}

// Every shipped signature must have a test case above.
func TestEveryShippedAppSignatureIsTested(t *testing.T) {
	tested := map[string]bool{}
	for _, tc := range appCases {
		tested[tc.sig] = true
	}
	for _, sig := range builtinApps {
		if !tested[sig.name] {
			t.Errorf("signature %q has no httptest case", sig.name)
		}
	}
}

func TestProbeAppsLookalikesAreNotMisattributed(t *testing.T) {
	cases := []struct {
		name   string
		si     ServiceInfo
		banner string
		routes map[string]func(http.ResponseWriter)
	}{
		{"a bare version API is not jupyter", ServiceInfo{Product: "jupyter", Service: "http"}, "", map[string]func(http.ResponseWriter){
			"/api": jsonRoute(200, `{"version":"2.0.0"}`),
		}},
		{"a titled app with a richer version API is not jupyter", generic, "", map[string]func(http.ResponseWriter){
			"/":    htmlRoute(200, "<title>Jupyter</title>"),
			"/api": jsonRoute(200, `{"version":"2.0.0","name":"x"}`),
		}},
		{"a bare version API is not ollama", ServiceInfo{Product: "ollama", Service: "http"}, "", map[string]func(http.ResponseWriter){
			"/api/version": jsonRoute(200, `{"version":"2.0.0"}`),
		}},
		{"forgejo is not gitea", generic, "", map[string]func(http.ResponseWriter){
			"/":               htmlRoute(200, "<title>Gitea</title>"),
			"/api/v1/version": jsonRoute(200, `{"version":"7.0.5+gitea-1.21.11"}`),
		}},
		{"podman is not docker", ServiceInfo{Product: "Docker", Service: "docker"}, "Server: Docker/4.9.3", map[string]func(http.ResponseWriter){
			"/version": jsonRoute(200, `{"Components":[{"Name":"Podman Engine","Version":"4.9.3"}],"Version":"4.9.3","ApiVersion":"1.41"}`),
		}},
		{"grafana without database key", ServiceInfo{Product: "grafana", Service: "http"}, "", map[string]func(http.ResponseWriter){
			"/api/health": jsonRoute(200, `{"version":"8.3.0"}`),
		}},
		{"no trigger, no probe", generic, "", map[string]func(http.ResponseWriter){
			"/api/health": jsonRoute(200, `{"database":"ok","version":"8.3.0"}`),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits int64
			srv := appServer(t, tc.routes, &hits)
			defer srv.Close()
			before := tc.si
			got := runApp(t, srv, tc.si, tc.banner)[serverPort(t, srv)]
			if got.Product != before.Product || got.Version != before.Version {
				t.Errorf("lookalike identified as %+v", got)
			}
		})
	}
}

func TestProbeAppsJupyterByItsSecurityPolicy(t *testing.T) {
	var hits int64
	srv := appServer(t, map[string]func(http.ResponseWriter){
		"/": func(w http.ResponseWriter) {
			w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'; report-uri /api/security/csp-report")
		},
		"/api": jsonRoute(200, `{"version":"2.12.0"}`),
	}, &hits)
	defer srv.Close()
	got := runApp(t, srv, generic, "")[serverPort(t, srv)]
	if got.Product != "Jupyter Server" || got.Version != "2.12.0" {
		t.Errorf("got %+v", got)
	}
}

func TestProbeAppsConfluentVersionIsNotApacheKafkas(t *testing.T) {
	var hits int64
	srv := appServer(t, map[string]func(http.ResponseWriter){
		"/": jsonRoute(200, `{"version":"7.5.0-ccs","commit":"x","kafka_cluster_id":"y"}`),
	}, &hits)
	defer srv.Close()
	got := runApp(t, srv, ServiceInfo{Product: "kafka", Service: "http"}, "")[serverPort(t, srv)]
	if got.Product != "Apache Kafka" || got.Version != "" {
		t.Errorf("got %+v, want Kafka Connect with no version", got)
	}
}

func TestProbeAppsUntriggeredPortGetsOnlyTheRootFetch(t *testing.T) {
	var hits int64
	srv := appServer(t, map[string]func(http.ResponseWriter){"/": htmlRoute(200, "<title>hello</title>")}, &hits)
	defer srv.Close()
	runApp(t, srv, ServiceInfo{Product: "nginx", Service: "http"}, "Server: nginx")
	if n := atomic.LoadInt64(&hits); n != 1 {
		t.Errorf("an unrecognised web port got %d requests, want only the root fetch", n)
	}
}

func TestProbeAppsSkipsNonWebPorts(t *testing.T) {
	var hits int64
	srv := appServer(t, nil, &hits)
	defer srv.Close()
	runApp(t, srv, ServiceInfo{Product: "OpenSSH", Service: "ssh"}, "SSH-2.0-OpenSSH_9.6")
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Errorf("a non-web port got %d HTTP requests", n)
	}
}

func TestProbeAppsRequestBudget(t *testing.T) {
	// Root redirects (1 hop), and the root body triggers several
	// signatures at once, none of which ever confirms.
	var hits int64
	routes := map[string]func(http.ResponseWriter){
		"/": func(w http.ResponseWriter) {
			w.Header().Set("Location", "/home")
			w.WriteHeader(http.StatusFound)
		},
		"/home": htmlRoute(200, "<title>Grafana</title><title>Prometheus</title><title>SonarQube</title><title>Argo CD</title> Gitea Apache Tomcat"),
	}
	srv := appServer(t, routes, &hits)
	defer srv.Close()
	runApp(t, srv, generic, "")
	if n := atomic.LoadInt64(&hits); n != maxAppRequestsPerPort {
		t.Errorf("%d requests sent to one port, want exactly the budget of %d", n, maxAppRequestsPerPort)
	}
}

func TestProbeAppsNeverFollowsOffHostRedirects(t *testing.T) {
	var otherHits, hits int64
	other := appServer(t, map[string]func(http.ResponseWriter){
		"/": htmlRoute(200, "<title>Grafana</title>"),
	}, &otherHits)
	defer other.Close()
	srv := appServer(t, map[string]func(http.ResponseWriter){
		"/": func(w http.ResponseWriter) {
			w.Header().Set("Location", other.URL+"/")
			w.WriteHeader(http.StatusFound)
		},
	}, &hits)
	defer srv.Close()
	runApp(t, srv, generic, "")
	if n := atomic.LoadInt64(&otherHits); n != 0 {
		t.Errorf("followed a redirect to another origin (%d requests)", n)
	}
}

func TestProbeAppsRejectsUnsafeVersionStrings(t *testing.T) {
	for _, v := range []string{`8.3.0<script>`, `8.3.0 \u001b[31m`, ``, `latest`, strings.Repeat("9", 80)} {
		var hits int64
		srv := appServer(t, map[string]func(http.ResponseWriter){
			"/api/health": jsonRoute(200, fmt.Sprintf(`{"database":"ok","version":%q}`, v)),
		}, &hits)
		got := runApp(t, srv, ServiceInfo{Product: "grafana", Service: "http"}, "")[serverPort(t, srv)]
		srv.Close()
		if got.Version != "" {
			t.Errorf("version %q accepted as %q", v, got.Version)
		}
		// The application is still confirmed (database key), just unversioned.
		if got.Product != "Grafana" {
			t.Errorf("confirmed Grafana without a valid version should still be named, got %+v", got)
		}
	}
}

func TestProbeAppsBoundsTheBody(t *testing.T) {
	var hits int64
	srv := appServer(t, map[string]func(http.ResponseWriter){
		"/": func(w http.ResponseWriter) {
			w.WriteHeader(200)
			chunk := []byte(strings.Repeat("A", 64<<10))
			for i := 0; i < 64; i++ { // 4 MiB
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte("<title>Grafana</title>"))
		},
		"/api/health": jsonRoute(200, `{"database":"ok","version":"8.3.0"}`),
	}, &hits)
	defer srv.Close()
	// The title past the 256 KiB cap is never seen, so the generic port
	// is not triggered as Grafana.
	got := runApp(t, srv, generic, "")[serverPort(t, srv)]
	if got.Product != "http" {
		t.Errorf("matched content past the body limit: %+v", got)
	}
}

func TestProbeAppsKeepsAVersionedProbeResultOverAnUnversionedApp(t *testing.T) {
	var hits int64
	srv := appServer(t, map[string]func(http.ResponseWriter){
		"/api/health": jsonRoute(200, `{"database":"ok"}`),
	}, &hits)
	defer srv.Close()
	got := runApp(t, srv, ServiceInfo{Product: "grafana-proxy", Version: "1.2.3", Service: "http"}, "")[serverPort(t, srv)]
	if got.Product != "grafana-proxy" || got.Version != "1.2.3" {
		t.Errorf("an unversioned app identification replaced a versioned one: %+v", got)
	}
}

func TestProbeAppsOverTLS(t *testing.T) {
	routes := map[string]func(http.ResponseWriter){
		"/api/health": jsonRoute(200, `{"database":"ok","version":"10.2.3"}`),
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := routes[r.URL.Path]; ok {
			h(w)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	for _, tlsKnown := range []bool{true, false} {
		// Without the TLS hint the plain-HTTP root fails and the probe
		// retries over HTTPS.
		got := runApp(t, srv, ServiceInfo{Product: "grafana", Service: "http", TLS: tlsKnown}, "")[serverPort(t, srv)]
		if got.Product != "Grafana" || got.Version != "10.2.3" || !got.TLS {
			t.Errorf("tls hint %v: got %+v", tlsKnown, got)
		}
	}
}

func TestProbeAppsHonoursContextCancellation(t *testing.T) {
	var hits int64
	srv := appServer(t, nil, &hits)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	port := serverPort(t, srv)
	services := map[int]*ServiceInfo{port: {Product: "grafana", Service: "http"}}
	ProbeApps(ctx, "127.0.0.1", []PortResult{{Port: port, Open: true}}, services)
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Errorf("a cancelled scan still sent %d requests", n)
	}
}

func TestTriggeredAppsPortHintRanksBelowContent(t *testing.T) {
	root := &appResponse{header: http.Header{}, body: []byte("<title>Gitea</title>")}
	got := triggeredApps(builtinApps, 3000, &ServiceInfo{Product: "http", Service: "http"}, root)
	if len(got) < 2 || got[0].name != "gitea" || got[1].name != "grafana" {
		names := []string{}
		for _, s := range got {
			names = append(names, s.name)
		}
		t.Errorf("port 3000 with a Gitea page: got order %v, want gitea before grafana", names)
	}
}
