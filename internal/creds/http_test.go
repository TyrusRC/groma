package creds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHTTPServiceNoAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"cluster_name":"test"}`))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("elasticsearch")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["elasticsearch"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit == nil {
		t.Fatal("expected a hit for no-auth elasticsearch")
	}
	if !strings.Contains(hit.Password, "no authentication") {
		t.Errorf("expected no-auth message, got %q", hit.Password)
	}
}

func TestHTTPServiceBasicAuth(t *testing.T) {
	accepted := Pair{User: "admin", Password: "Harbor12345"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != accepted.User || pass != accepted.Password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"username":"admin"}`))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("harbor")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["harbor"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit == nil {
		t.Fatal("expected a hit for harbor default creds")
	}
	if hit.User != "admin" || hit.Password != "Harbor12345" {
		t.Errorf("expected admin/Harbor12345, got %s/%s", hit.User, hit.Password)
	}
}

func TestHTTPServiceJSONAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/login" {
			b, _ := io.ReadAll(r.Body)
			var creds map[string]string
			_ = json.Unmarshal(b, &creds)
			if creds["user"] == "admin" && creds["password"] == "admin" {
				w.Write([]byte(`{"message":"Logged in"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("grafana")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["grafana"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit == nil {
		t.Fatal("expected a hit for grafana default creds")
	}
}

func TestHTTPServiceNoHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("harbor")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["harbor"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit != nil {
		t.Errorf("expected no hit, got %+v", hit)
	}
}

func TestHTTPServiceUnknownReturnsNil(t *testing.T) {
	checker := CheckHTTPService("nonexistent_service")
	hit, err := checker(context.Background(), "127.0.0.1", 9999, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit != nil {
		t.Errorf("expected nil for unknown service, got %+v", hit)
	}
}

func TestHTTPServiceDockerNoAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			w.Write([]byte("OK"))
		}
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("docker")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["docker"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit == nil {
		t.Fatal("expected no-auth hit for docker")
	}
}

func TestHTTPServiceOllamaNoAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			w.Write([]byte(`{"models":[]}`))
		}
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	checker := CheckHTTPService("ollama")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hit, err := checker(ctx, host, port, DefaultPairs["ollama"])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hit == nil {
		t.Fatal("expected no-auth hit for ollama")
	}
}

func httpHostPort(t *testing.T, url string) (string, int) {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(url, "http://"))
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// A catch-all server that returns 200 to every request must not be reported
// as having default credentials (n8n/neo4j/influxdb had no body marker).
func TestHTTPServiceCatchAllIsNotDefaultCreds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>app</html>"))
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)
	for _, svc := range []string{"n8n", "neo4j", "influxdb", "couchdb", "jupyter", "harbor"} {
		hit, err := CheckHTTPService(svc)(context.Background(), host, port, DefaultPairs[svc])
		if err != nil {
			t.Fatalf("%s: %v", svc, err)
		}
		if hit != nil {
			t.Errorf("%s: catch-all server must not yield a hit, got %+v", svc, hit)
		}
	}
}

// A login that redirects (302 to a 200 page) is not an accepted credential.
func TestHTTPServiceRedirectIsNotSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("Tomcat login page"))
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)
	hit, err := CheckHTTPService("tomcat")(context.Background(), host, port, DefaultPairs["tomcat"])
	if err != nil || hit != nil {
		t.Errorf("redirect must not be a hit: %+v %v", hit, err)
	}
}

// A catch-all 200 on an unknown path must not count as "no authentication".
func TestHTTPServiceCatchAllIsNotNoAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>spa</html>"))
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)
	hit, err := CheckHTTPService("chromadb")(context.Background(), host, port, nil)
	if err != nil || hit != nil {
		t.Errorf("catch-all must not be no-auth: %+v %v", hit, err)
	}
}

// Credentials with JSON/form metacharacters must arrive intact: no broken
// JSON, no injected fields, no form-parameter smuggling.
func TestHTTPJSONCredentialsAreEscaped(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)
	pair := Pair{User: `ad"min","injected":"1`, Password: `pa\ss"}\`}

	if _, err := CheckHTTPService("grafana")(context.Background(), host, port, []Pair{pair}); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("body is not valid JSON: %v: %q", err, gotBody)
	}
	if len(decoded) != 2 || decoded["user"] != pair.User || decoded["password"] != pair.Password {
		t.Errorf("credentials altered or fields injected: %v", decoded)
	}
}

func TestHTTPFormCredentialsAreEncoded(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)
	pair := Pair{User: "a&grant_type=evil", Password: "p=w&x y%"}

	if _, err := CheckHTTPService("keycloak")(context.Background(), host, port, []Pair{pair}); err != nil {
		t.Fatal(err)
	}
	values, err := url.ParseQuery(string(gotBody))
	if err != nil {
		t.Fatal(err)
	}
	if values.Get("username") != pair.User || values.Get("password") != pair.Password || values.Get("grant_type") != "password" {
		t.Errorf("form values altered or injected: %v", values)
	}
}

func TestHTTPThrottleStopsAttempts(t *testing.T) {
	var logins int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" { // "/" is the http-vs-https scheme probe, not a login attempt
			logins++
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	host, port := httpHostPort(t, srv.URL)

	_, err := CheckHTTPService("grafana")(context.Background(), host, port, DefaultPairs["grafana"])
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("want ErrLockoutSuspected, got %v", err)
	}
	// control + at most maxConsecutiveLockoutSignals attempts
	if logins > 1+maxConsecutiveLockoutSignals {
		t.Errorf("kept attacking a throttling target: %d requests", logins)
	}
}
