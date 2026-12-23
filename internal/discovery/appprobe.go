package discovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/netutil"
)

// The app probe: a small, bounded follow-up on ports the service probes
// already identified as HTTP(S), which reads an application's version from
// a documented public endpoint (Grafana /api/health, Jenkins' X-Jenkins
// header, ...) so version-range CVE checks can match products whose Server
// header says nothing. Signatures live in data/apps.yaml.

const (
	appProbeWorkers = 10
	// maxAppRequestsPerPort caps every HTTP request sent to one port:
	// the root fetch, a redirect hop and each signature request.
	maxAppRequestsPerPort = 4
	maxAppBodyBytes       = 256 << 10
	maxAppHeaderBytes     = 64 << 10
	maxAppRedirects       = 1
	maxAppVersionLen      = 64
)

// appVersionRe is the allowlist every extracted version must pass.
var appVersionRe = regexp.MustCompile(`^[0-9][A-Za-z0-9._+-]*$`)

var errAppBudget = errors.New("app probe: request budget exhausted")

// ProbeApps runs the app probe on every open port that services names as
// HTTP(S) and replaces a port's ServiceInfo when an application signature
// identifies it: always when it yields a version, otherwise only when the
// existing entry has no version either. services is updated in place.
// Connections are paced through ctx (see WithPacing).
func ProbeApps(ctx context.Context, host string, results []PortResult, services map[int]*ServiceInfo) {
	type job struct {
		r  PortResult
		si *ServiceInfo
	}
	var jobs []job
	for _, r := range results {
		if si := services[r.Port]; r.Open && isWebService(r, si) {
			jobs = append(jobs, job{r: r, si: si})
		}
	}
	if len(jobs) == 0 || ctx.Err() != nil {
		return
	}
	found := make([]*ServiceInfo, len(jobs))
	sem := make(chan struct{}, appProbeWorkers)
	var wg sync.WaitGroup
	for i := range jobs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			found[i] = probeApp(ctx, host, jobs[i].r, jobs[i].si)
		}(i)
	}
	wg.Wait()
	for i, app := range found {
		if app == nil {
			continue
		}
		if old := jobs[i].si; app.Version != "" || old == nil || old.Version == "" {
			// Keep what the HTTP probe learned; the app signature only
			// adds the product and version.
			if old := jobs[i].si; old != nil {
				if app.HTTPServer == "" {
					app.HTTPServer = old.HTTPServer
				}
				if app.HTTPTitle == "" {
					app.HTTPTitle = old.HTTPTitle
				}
				if app.RedirectHost == "" {
					app.RedirectHost = old.RedirectHost
				}
				if app.Note == "" {
					app.Note = old.Note
				}
			}
			services[jobs[i].r.Port] = app
		}
	}
}

// isWebService reports whether a probed port spoke HTTP.
func isWebService(r PortResult, si *ServiceInfo) bool {
	if si == nil {
		return false
	}
	return si.Service == "http" || si.Service == "https" ||
		strings.HasPrefix(r.Banner, "Server: ") || strings.HasPrefix(r.Banner, "X-Powered-By: ")
}

// probeApp fetches the port's root, picks the triggered signatures and
// returns the first identification, or nil.
func probeApp(ctx context.Context, host string, r PortResult, si *ServiceInfo) *ServiceInfo {
	useTLS := si.TLS || si.Service == "https" || implicitTLSPorts[r.Port]
	f := newAppFetcher(host, r.Port, useTLS)
	defer f.close()

	root := f.root(ctx)
	if root == nil {
		return nil
	}
	var fallback *ServiceInfo
	for _, sig := range triggeredApps(builtinApps, r.Port, si, root) {
		version, confirmed := f.evaluate(ctx, sig)
		if version == "" && !confirmed {
			continue
		}
		app := &ServiceInfo{Product: sig.product, Version: version, CPEs: []string{sig.cpe}, Service: sig.service, Source: core.ServiceSourceProbe, TLS: f.useTLS}
		if version != "" {
			return app
		}
		if fallback == nil {
			fallback = app
		}
	}
	return fallback
}

// triggeredApps returns the signatures whose trigger fires, strongest
// first: one named by the product, a header or the root body before one
// suggested only by its port number. Signature-file order breaks ties.
func triggeredApps(sigs []appSignature, port int, si *ServiceInfo, root *appResponse) []appSignature {
	identified := si.Product + " " + si.Service
	type scored struct {
		sig   appSignature
		score int
	}
	var hits []scored
	for _, sig := range sigs {
		t := sig.trigger
		score := 0
		switch {
		case t.identified != nil && t.identified.MatchString(identified),
			t.header != "" && root.headerMatches(t.header, t.headerRegex),
			t.body != nil && t.body.Match(root.body):
			score = 2
		case t.ports[port]:
			score = 1
		}
		if score > 0 {
			hits = append(hits, scored{sig, score})
		}
	}
	sort.SliceStable(hits, func(a, b int) bool { return hits[a].score > hits[b].score })
	out := make([]appSignature, len(hits))
	for i, h := range hits {
		out[i] = h.sig
	}
	return out
}

// appResponse is one bounded HTTP response.
type appResponse struct {
	status  int
	header  http.Header
	body    []byte
	decoded bool
	doc     any
}

func (r *appResponse) headerMatches(name string, re *regexp.Regexp) bool {
	values := r.header.Values(name)
	if re == nil {
		return len(values) > 0
	}
	for _, v := range values {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

// json decodes the body once; nil when it is not a JSON object.
func (r *appResponse) json() any {
	if !r.decoded {
		r.decoded = true
		trimmed := bytes.TrimSpace(r.body)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			var doc any
			if dec.Decode(&doc) == nil {
				r.doc = doc
			}
		}
	}
	return r.doc
}

// jsonLookup walks a dotted path through nested objects.
func jsonLookup(doc any, path string) (any, bool) {
	cur := doc
	for _, key := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[key]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// jsonScalar renders a string or number value; anything else is "".
func jsonScalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	}
	return ""
}

// appFetcher sends the probe's GETs to one port under a fixed budget.
type appFetcher struct {
	client   *http.Client
	tr       *http.Transport
	hostPort string
	useTLS   bool
	left     int
	cache    map[string]*appResponse
}

func newAppFetcher(host string, port int, useTLS bool) *appFetcher {
	f := &appFetcher{
		hostPort: net.JoinHostPort(host, strconv.Itoa(port)),
		useTLS:   useTLS,
		left:     maxAppRequestsPerPort,
		cache:    map[string]*appResponse{},
	}
	f.tr = &http.Transport{
		Proxy: nil, // talk to the target itself, never through an environment proxy
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return DialTCP(ctx, addr, probeTimeout)
		},
		// Inspection only: the version is read, nothing is trusted or sent.
		TLSClientConfig:        inspectionTLSConfig(hostFromAddr(f.hostPort), tls.VersionTLS10, 0),
		TLSHandshakeTimeout:    probeTimeout,
		ResponseHeaderTimeout:  probeTimeout,
		MaxResponseHeaderBytes: maxAppHeaderBytes,
		DisableCompression:     true,
		// One connection per request: a pooled idle connection would hold
		// a pacing-gate slot after the request finished.
		DisableKeepAlives: true,
	}
	f.client = &http.Client{
		Transport: budgetTransport{f},
		// Follow at most one redirect, and only on the same origin: the
		// probe never leaves the port it was pointed at.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxAppRedirects || req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return f
}

// budgetTransport charges every round trip, redirects included, to the
// fetcher's per-port budget.
type budgetTransport struct{ f *appFetcher }

func (b budgetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if b.f.left <= 0 {
		return nil, errAppBudget
	}
	b.f.left--
	return b.f.tr.RoundTrip(req)
}

func (f *appFetcher) close() { f.tr.CloseIdleConnections() }

// root fetches "/", retrying once over the other scheme when the guessed
// one does not complete an HTTP exchange at all.
func (f *appFetcher) root(ctx context.Context) *appResponse {
	resp, err := f.fetch(ctx, appRootPath)
	wrongScheme := resp == nil && err != nil && !errors.Is(err, errAppBudget)
	if !f.useTLS && resp != nil && tlsRequiredReply(resp) {
		wrongScheme, resp = true, nil
	}
	if wrongScheme && ctx.Err() == nil {
		f.useTLS = !f.useTLS
		resp, _ = f.fetch(ctx, appRootPath)
	}
	f.cache[appRootPath] = resp
	return resp
}

// tlsRequiredReply recognises the 400 that Go's net/http and nginx send
// back for a plain-HTTP request on a TLS port.
func tlsRequiredReply(resp *appResponse) bool {
	return resp.status == http.StatusBadRequest &&
		(bytes.Contains(resp.body, []byte("HTTP request to an HTTPS server")) ||
			bytes.Contains(resp.body, []byte("plain HTTP request was sent to HTTPS port")))
}

// get returns path's response from cache or the network; nil on failure.
func (f *appFetcher) get(ctx context.Context, path string) *appResponse {
	if resp, ok := f.cache[path]; ok {
		return resp
	}
	resp, _ := f.fetch(ctx, path)
	f.cache[path] = resp
	return resp
}

func (f *appFetcher) fetch(ctx context.Context, path string) (*appResponse, error) {
	if f.left <= 0 {
		return nil, errAppBudget
	}
	scheme := "http"
	if f.useTLS {
		scheme = "https"
	}
	reqCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	// An IPv6 zone ("%eth0") must be percent-escaped inside a URL.
	urlHost := strings.Replace(f.hostPort, "%", "%25", 1)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, scheme+"://"+urlHost+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "groma/1.0")
	req.Header.Set("Accept", "*/*")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAppBodyBytes))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	return &appResponse{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// evaluate runs one signature's requests in order and returns the first
// valid version, and whether any request confirmed the application.
func (f *appFetcher) evaluate(ctx context.Context, sig appSignature) (version string, confirmed bool) {
	for _, req := range sig.requests {
		resp := f.get(ctx, req.path)
		if resp == nil || !req.confirmed(resp) {
			continue
		}
		if v := req.extractVersion(resp); v != "" {
			return v, true
		}
		if len(req.confirmKeys) > 0 || req.confirmBody != nil {
			confirmed = true
		}
	}
	return "", confirmed
}

func (q appRequest) confirmed(resp *appResponse) bool {
	if q.confirmBody != nil && !q.confirmBody.Match(resp.body) {
		return false
	}
	for _, k := range q.confirmKeys {
		if _, ok := jsonLookup(resp.json(), k); !ok {
			return false
		}
	}
	return true
}

func (q appRequest) extractVersion(resp *appResponse) string {
	var src string
	switch q.from {
	case appExtractFromHeader:
		src = resp.header.Get(q.key)
	case appExtractFromJSON:
		v, _ := jsonLookup(resp.json(), q.key)
		src = jsonScalar(v)
	case appExtractFromBody:
		src = string(resp.body)
	}
	if q.re != nil {
		m := q.re.FindStringSubmatch(src)
		if m == nil {
			return ""
		}
		src = m[q.verIdx]
	}
	return cleanAppVersion(src)
}

// cleanAppVersion trims a "v" prefix and returns the version only if it
// passes the allowlist; anything else is dropped, not repaired.
func cleanAppVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if len(v) > maxAppVersionLen || !appVersionRe.MatchString(v) {
		return ""
	}
	return netutil.SanitizeText(v, maxAppVersionLen)
}
