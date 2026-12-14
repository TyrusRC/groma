package creds

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const httpDialTimeout = 5 * time.Second

// httpServiceDef describes an HTTP-based service's auth check.
type httpServiceDef struct {
	Service string

	// No-auth detection: GET this path; if status is in NoAuthCodes and
	// (NoAuthBody=="" or body contains NoAuthBody), no auth is required.
	NoAuthPath  string
	NoAuthCodes []int
	NoAuthBody  string

	// Credential check method.
	AuthMethod string // "basic", "json", "form", "bearer", "header"
	AuthPath   string
	AuthHeader string // for "header" method: custom header name (e.g. "X-Api-Key")

	// For "json" method: the JSON object keys that carry the user and the
	// password. The body is built with json.Marshal, never string
	// interpolation, so credentials containing quotes or backslashes
	// cannot break the document or inject fields.
	JSONUserKey string
	JSONPassKey string
	// Success detection for credential checks.
	SuccessCodes []int
	SuccessBody  string // substring match
	// Failure detection (some APIs return 200 with error in body).
	FailBody string
}

// httpServices defines every HTTP-based service groma can check.
var httpServices = map[string]httpServiceDef{
	"elasticsearch": {
		Service: "elasticsearch", NoAuthPath: "/", NoAuthCodes: []int{200}, NoAuthBody: "cluster_name",
		AuthMethod: "basic", AuthPath: "/", SuccessCodes: []int{200}, SuccessBody: "cluster_name",
	},
	"couchdb": {
		Service: "couchdb", NoAuthPath: "/_all_dbs", NoAuthCodes: []int{200},
		AuthMethod: "basic", AuthPath: "/_session", SuccessCodes: []int{200}, SuccessBody: `"ok"`,
	},
	"tomcat": {
		Service:    "tomcat",
		AuthMethod: "basic", AuthPath: "/manager/html", SuccessCodes: []int{200}, SuccessBody: "Tomcat",
	},
	"jenkins": {
		Service: "jenkins", NoAuthPath: "/api/json", NoAuthCodes: []int{200}, NoAuthBody: "Jenkins",
		AuthMethod: "basic", AuthPath: "/api/json", SuccessCodes: []int{200}, SuccessBody: "Jenkins",
	},
	"grafana": {
		Service:    "grafana",
		AuthMethod: "json", AuthPath: "/api/login", JSONUserKey: "user", JSONPassKey: "password",
		SuccessCodes: []int{200}, SuccessBody: "Logged in",
	},
	"rabbitmq": {
		Service:    "rabbitmq",
		AuthMethod: "basic", AuthPath: "/api/overview", SuccessCodes: []int{200}, SuccessBody: "cluster_name",
	},
	"docker": {
		Service: "docker", NoAuthPath: "/_ping", NoAuthCodes: []int{200}, NoAuthBody: "OK",
	},
	"kubernetes": {
		Service: "kubernetes", NoAuthPath: "/api", NoAuthCodes: []int{200}, NoAuthBody: "versions",
	},
	"consul": {
		Service: "consul", NoAuthPath: "/v1/agent/self", NoAuthCodes: []int{200}, NoAuthBody: "Config",
	},
	"minio": {
		Service:    "minio",
		AuthMethod: "json", AuthPath: "/minio/login", JSONUserKey: "accessKey", JSONPassKey: "secretKey",
		SuccessCodes: []int{200}, SuccessBody: "token",
	},
	"portainer": {
		Service: "portainer", NoAuthPath: "/api/status", NoAuthCodes: []int{200},
		AuthMethod: "json", AuthPath: "/api/auth", JSONUserKey: "username", JSONPassKey: "password",
		SuccessCodes: []int{200}, SuccessBody: "jwt",
	},
	"traefik": {
		Service: "traefik", NoAuthPath: "/api/overview", NoAuthCodes: []int{200}, NoAuthBody: "http",
	},
	"prometheus": {
		Service: "prometheus", NoAuthPath: "/api/v1/status/config", NoAuthCodes: []int{200}, NoAuthBody: "status",
	},
	"harbor": {
		Service:    "harbor",
		AuthMethod: "basic", AuthPath: "/api/v2.0/users/current", SuccessCodes: []int{200}, SuccessBody: "username",
	},
	"argocd": {
		Service:    "argocd",
		AuthMethod: "json", AuthPath: "/api/v1/session", JSONUserKey: "username", JSONPassKey: "password",
		SuccessCodes: []int{200}, SuccessBody: "token",
	},
	"gitea": {
		Service: "gitea", NoAuthPath: "/api/v1/settings/api", NoAuthCodes: []int{200},
		AuthMethod: "basic", AuthPath: "/api/v1/user", SuccessCodes: []int{200}, SuccessBody: "login",
	},
	"jupyter": {
		Service: "jupyter", NoAuthPath: "/api/kernels", NoAuthCodes: []int{200},
		AuthMethod: "header", AuthPath: "/api/kernels", AuthHeader: "Authorization",
		SuccessCodes: []int{200},
	},
	"ollama": {
		Service: "ollama", NoAuthPath: "/api/tags", NoAuthCodes: []int{200}, NoAuthBody: "models",
	},
	"chromadb": {
		Service: "chromadb", NoAuthPath: "/api/v1/heartbeat", NoAuthCodes: []int{200},
	},
	"qdrant": {
		Service: "qdrant", NoAuthPath: "/collections", NoAuthCodes: []int{200}, NoAuthBody: "result",
		AuthMethod: "header", AuthPath: "/collections", AuthHeader: "api-key",
		SuccessCodes: []int{200}, SuccessBody: "result",
	},
	"airflow": {
		Service:    "airflow",
		AuthMethod: "basic", AuthPath: "/api/v1/dags", SuccessCodes: []int{200}, SuccessBody: "dags",
	},
	"metabase": {
		Service: "metabase", NoAuthPath: "/api/session/properties", NoAuthCodes: []int{200},
		AuthMethod: "json", AuthPath: "/api/session", JSONUserKey: "username", JSONPassKey: "password",
		SuccessCodes: []int{200}, SuccessBody: "id",
	},
	"n8n": {
		Service: "n8n", NoAuthPath: "/api/v1/workflows", NoAuthCodes: []int{200},
		AuthMethod: "basic", AuthPath: "/api/v1/workflows", SuccessCodes: []int{200}, SuccessBody: `"data"`,
	},
	"mlflow": {
		Service: "mlflow", NoAuthPath: "/api/2.0/mlflow/experiments/search", NoAuthCodes: []int{200},
	},
	"weaviate": {
		Service: "weaviate", NoAuthPath: "/v1/meta", NoAuthCodes: []int{200}, NoAuthBody: "version",
	},
	"keycloak": {
		Service:    "keycloak",
		AuthMethod: "form", AuthPath: "/realms/master/protocol/openid-connect/token",
		SuccessCodes: []int{200}, SuccessBody: "access_token",
	},
	"neo4j": {
		Service:    "neo4j",
		AuthMethod: "basic", AuthPath: "/db/neo4j/tx", SuccessCodes: []int{200}, SuccessBody: "commit",
	},
	"influxdb": {
		Service: "influxdb", NoAuthPath: "/api/v2/authorizations", NoAuthCodes: []int{200},
		AuthMethod: "basic", AuthPath: "/api/v2/authorizations", SuccessCodes: []int{200}, SuccessBody: "authorizations",
	},
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: httpDialTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
			DialContext:       dialTCPContext(httpDialTimeout),
		},
		// Never follow redirects: a login redirect or catch-all SPA bounce
		// to a 200 page would otherwise look like an accepted credential.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// CheckHTTPService is the generic checker for HTTP-based services.
func CheckHTTPService(svcName string) CheckFunc {
	return func(ctx context.Context, host string, port int, attempts []Pair) (*Hit, error) {
		attempts = normalizePairs(attempts)
		def, ok := httpServices[svcName]
		if !ok {
			return nil, nil
		}
		client := newHTTPClient()
		base, err := resolveHTTPBase(ctx, client, host, port)
		if err != nil {
			return nil, fmt.Errorf("creds: %s %s: %w", def.Service, net.JoinHostPort(host, fmt.Sprintf("%d", port)), err)
		}

		// Phase 1: no-auth detection. Without a body marker a catch-all
		// server (SPA, reverse proxy) answers 200 everywhere, so an
		// unknown path must NOT also look like "no auth".
		if def.NoAuthPath != "" {
			noAuth, err := httpCheckNoAuth(ctx, client, base, def)
			if err != nil {
				return nil, fmt.Errorf("creds: %s %s: %w", def.Service, base, err)
			}
			if noAuth && (def.NoAuthBody != "" || !httpIsCatchAll(ctx, client, base)) {
				return &Hit{
					Service:  def.Service,
					User:     "",
					Password: "(none — no authentication required)",
					NoAuth:   true,
					Evidence: fmt.Sprintf("GET %s answered without credentials", def.NoAuthPath),
				}, nil
			}
		}

		// Phase 2: credential check.
		if def.AuthMethod == "" {
			return nil, nil
		}
		// Negative control: a random credential must be rejected. If it is
		// accepted the endpoint accepts anything, so a "default" login proves nothing.
		if len(attempts) > 0 {
			accepted, _, err := httpTryAuth(ctx, client, base, def, Pair{User: "groma-" + randomToken(), Password: randomToken()})
			if err != nil {
				return nil, fmt.Errorf("creds: %s %s: %w", def.Service, base, err)
			}
			if accepted {
				return nil, nil
			}
		}
		var guard lockoutGuard
		for i, p := range attempts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			ok, throttled, err := httpTryAuth(ctx, client, base, def, p)
			if err != nil {
				return nil, fmt.Errorf("creds: %s %s: %w", def.Service, base, err)
			}
			if err := guard.record(throttled); err != nil {
				return nil, fmt.Errorf("creds: %s %s: %w", def.Service, base, err)
			}
			if ok {
				return &Hit{Service: def.Service, User: p.User, Password: p.Password}, nil
			}
			if i < len(attempts)-1 {
				if err := sleepBetweenAttempts(ctx); err != nil {
					return nil, err
				}
			}
		}
		return nil, nil
	}
}

// tlsFirstPorts are ports whose HTTP API conventionally speaks TLS
// (HTTPS, Kubernetes API, Docker over TLS and the usual alternates).
var tlsFirstPorts = map[int]bool{443: true, 2376: true, 6443: true, 8443: true, 9443: true}

// resolveHTTPBase picks the scheme the port actually speaks: the
// conventional one first, then the other when the first cannot be reached
// over HTTP or answers that it wants TLS ("plain HTTP request was sent to
// HTTPS port"). An error means neither scheme answered.
func resolveHTTPBase(ctx context.Context, client *http.Client, host string, port int) (string, error) {
	hostPort := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	order := []string{"http", "https"}
	if tlsFirstPorts[port] {
		order = []string{"https", "http"}
	}
	var firstErr error
	for _, scheme := range order {
		base := scheme + "://" + hostPort
		wantsTLS, err := httpProbeScheme(ctx, client, base)
		if err == nil && !(scheme == "http" && wantsTLS) {
			return base, nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	if firstErr == nil {
		// Plain HTTP answered "use HTTPS" and HTTPS answered too: unreachable,
		// since a successful HTTPS probe returns above.
		return order[0] + "://" + hostPort, nil
	}
	return "", firstErr
}

// httpProbeScheme sends one GET / and reports whether the reply is the
// "you spoke HTTP to a TLS port" 400 that Go, nginx and others send.
func httpProbeScheme(ctx context.Context, client *http.Client, base string) (wantsTLS bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		return false, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.Contains(strings.ToLower(string(body)), "https"), nil
}

// httpIsCatchAll reports whether the server answers 200 for a path that
// cannot exist.
func httpIsCatchAll(ctx context.Context, client *http.Client, base string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/groma-"+randomToken(), nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func httpCheckNoAuth(ctx context.Context, client *http.Client, base string, def httpServiceDef) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+def.NoAuthPath, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	for _, code := range def.NoAuthCodes {
		if resp.StatusCode == code {
			if def.NoAuthBody == "" || strings.Contains(string(body), def.NoAuthBody) {
				return true, nil
			}
		}
	}
	return false, nil
}

func httpTryAuth(ctx context.Context, client *http.Client, base string, def httpServiceDef, p Pair) (accepted, throttled bool, err error) {
	var req *http.Request

	switch def.AuthMethod {
	case "basic":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+def.AuthPath, nil)
		if err != nil {
			return false, false, err
		}
		req.SetBasicAuth(p.User, p.Password)

	case "json":
		payload, marshalErr := json.Marshal(map[string]string{def.JSONUserKey: p.User, def.JSONPassKey: p.Password})
		if marshalErr != nil {
			return false, false, marshalErr
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+def.AuthPath, bytes.NewReader(payload))
		if err != nil {
			return false, false, err
		}
		req.Header.Set("Content-Type", "application/json")

	case "form":
		formData := url.Values{
			"grant_type": {"password"},
			"username":   {p.User},
			"password":   {p.Password},
			"client_id":  {"admin-cli"},
		}.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+def.AuthPath, strings.NewReader(formData))
		if err != nil {
			return false, false, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	case "header":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+def.AuthPath, nil)
		if err != nil {
			return false, false, err
		}
		if def.AuthHeader == "Authorization" {
			req.Header.Set("Authorization", "token "+p.Password)
		} else {
			req.Header.Set(def.AuthHeader, p.Password)
		}

	case "bearer":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+def.AuthPath, nil)
		if err != nil {
			return false, false, err
		}
		req.Header.Set("Authorization", "Bearer "+p.Password)

	default:
		return false, false, nil
	}

	resp, err := client.Do(req)
	if err != nil {
		// A connection failure is not a rejected login: the check did not
		// complete, and the caller records a coverage gap.
		return false, false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyStr := string(body)

	// 429 (Too Many Requests) and 423 (Locked) are explicit throttle/lockout
	// signals; a failed login whose body reads like a lockout is one too.
	isRejected := resp.StatusCode >= 400
	throttled = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusLocked ||
		(isRejected && looksLikeLockout(bodyStr))

	if def.FailBody != "" && strings.Contains(bodyStr, def.FailBody) {
		return false, throttled, nil
	}

	for _, code := range def.SuccessCodes {
		if resp.StatusCode == code {
			if def.SuccessBody == "" || strings.Contains(bodyStr, def.SuccessBody) {
				return true, false, nil
			}
		}
	}
	return false, throttled, nil
}

// base64Plain encodes user+password as SMTP AUTH PLAIN: \x00user\x00password.
func base64Plain(user, password string) string {
	plain := "\x00" + user + "\x00" + password
	return base64.StdEncoding.EncodeToString([]byte(plain))
}
