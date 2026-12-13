package nvd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCPENamesSplitWithUnsplitFallback(t *testing.T) {
	names, err := CPENames("cpe:/a:openbsd:openssh", "8.9p1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*",
		"cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
	}
	if len(names) != 2 || names[0] != want[0] || names[1] != want[1] {
		t.Errorf("got %v, want %v", names, want)
	}
	names, _ = CPENames("cpe:/a:apache:http_server", "2.4.49")
	if len(names) != 1 {
		t.Errorf("a product without a suffix convention needs one name, got %v", names)
	}
}

// Regression: the banner version was spliced into the CPE unescaped, so a
// hostile banner could add fields or wildcard the version.
func TestCPENamesRejectsUnsafeBannerVersion(t *testing.T) {
	for _, v := range []string{"8.9:*:*", "*", "8.?", `8.9\:x`, "8.9 p1", "8.9&apiKey=x", "8.9/../", strings.Repeat("9", 65)} {
		if _, err := CPENames("cpe:/a:openbsd:openssh", v); err == nil {
			t.Errorf("version %q must be rejected", v)
		}
	}
	if _, err := CPENames("cpe:/a:open?bsd:openssh", "1.0"); err == nil {
		t.Error("a CPE component with a wildcard must be rejected")
	}
	if _, err := CPENames("not-a-cpe", "1.0"); err == nil {
		t.Error("a non-CPE must be rejected")
	}
}

func TestQueryRejectsMalformedCPEName(t *testing.T) {
	c := NewClient("", "")
	c.BaseURL = "http://127.0.0.1:1" // must never be contacted
	if _, err := c.QueryByCPE(context.Background(), "cpe:2.3:a:x:y:1.0&isVulnerable=false"); err == nil {
		t.Error("a CPE name with URL metacharacters must be refused before any request")
	}
}

func TestQuerySendsIsVulnerableAndNoRejected(t *testing.T) {
	var rawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		w.Write([]byte(fakeNVDResponse))
	}))
	defer srv.Close()
	c := NewClient("", "")
	c.BaseURL = srv.URL
	if _, err := c.QueryByCPE(context.Background(), "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"isVulnerable", "noRejected"} {
		found := false
		for _, p := range strings.Split(rawQuery, "&") {
			if p == flag {
				found = true
			}
		}
		if !found {
			t.Errorf("query %q must carry the value-less %s flag", rawQuery, flag)
		}
	}
}

func TestQueryCapsResponseSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"totalResults":1,"vulnerabilities":[],"pad":"`))
		chunk := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < (maxResponseBytes>>20)+2; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		w.Write([]byte(`"}`))
	}))
	defer srv.Close()
	c := NewClient("", "")
	c.BaseURL = srv.URL
	_, err := c.QueryByCPE(context.Background(), "cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("an oversized response must be refused, got %v", err)
	}
}

func TestQueryRetriesThrottledResponses(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&calls, 1) {
		case 1:
			w.WriteHeader(http.StatusForbidden)
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.Write([]byte(fakeNVDResponse))
		}
	}))
	defer srv.Close()
	c := NewClient("", "")
	c.BaseURL = srv.URL
	c.retryBackoff = time.Millisecond
	matches, err := c.QueryByCPE(context.Background(), "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
	if err != nil {
		t.Fatalf("a throttled request must be retried, got %v", err)
	}
	if len(matches) != 1 || atomic.LoadInt32(&calls) != 3 {
		t.Errorf("expected success on the 3rd call, got %d matches after %d calls", len(matches), calls)
	}
}

func TestQueryGivesUpAfterMaxRetries(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := NewClient("", "")
	c.BaseURL = srv.URL
	c.retryBackoff = time.Millisecond
	if _, err := c.QueryByCPE(context.Background(), "cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"); err == nil {
		t.Fatal("persistent throttling must surface as an error")
	}
	if got := atomic.LoadInt32(&calls); got != maxRetries+1 {
		t.Errorf("expected %d attempts, got %d", maxRetries+1, got)
	}
}

// Regression: the fixed-window limiter let every waiter refill the bucket
// on wake-up, so concurrent callers issued far more than the limit per
// window.
func TestRateLimitSlidingWindowUnderConcurrency(t *testing.T) {
	c := NewClient("", "")
	c.limit = 3
	c.window = 150 * time.Millisecond

	var mu sync.Mutex
	var stamps []time.Time
	var wg sync.WaitGroup
	for i := 0; i < 9; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.rateLimit(context.Background()); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			stamps = append(stamps, time.Now())
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(stamps) != 9 {
		t.Fatalf("expected 9 grants, got %d", len(stamps))
	}
	// No window-long interval may contain more than limit grants. Allow a
	// small scheduling slack on the window edge.
	slack := 10 * time.Millisecond
	for _, a := range stamps {
		n := 0
		for _, b := range stamps {
			if !b.Before(a) && b.Sub(a) < c.window-slack {
				n++
			}
		}
		if n > c.limit {
			t.Fatalf("%d grants within one %v window, limit is %d", n, c.window, c.limit)
		}
	}
}

func TestRateLimitHonoursContext(t *testing.T) {
	c := NewClient("", "")
	c.limit = 1
	c.window = time.Hour
	if err := c.rateLimit(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.rateLimit(ctx); err == nil {
		t.Fatal("a full window must block until the context ends")
	}
}
