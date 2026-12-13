package cmd

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// planTestEnv isolates a `groma plan` run: temp data dir, no raw sockets,
// and an RTT sampler that fails the test if anything tries to probe.
func planTestEnv(t *testing.T) {
	t.Helper()
	resetScanState(t)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("GROMA_SSH_USER", "")
	t.Setenv("GROMA_WINRM_USER", "")
	oldRaw, oldRTT := rawSocketsAvailable, rttSampler
	t.Cleanup(func() { rawSocketsAvailable, rttSampler = oldRaw, oldRTT })
	rawSocketsAvailable = func() bool { return false }
	rttSampler = func(context.Context, []string, *discovery.RateLimiter) time.Duration {
		t.Error("groma plan must not sample the RTT (no traffic to targets)")
		return 0
	}
}

func TestPlanCommandDescribesTheScan(t *testing.T) {
	planTestEnv(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	auth := writeAuthFile(t, authDoc)
	out, err := executeRoot(t, "plan", "--auth", auth, "--fail-on", "high,kev", "--safe", "-o", "out.sarif",
		"--webhook", "https://hooks.example.com/services/T000/B000/"+testSecret, "10.0.0.0/30", "10.0.1.9", "198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"dry run",
		"6 host(s)",
		"direct full-range scan (1-65535), connect",
		"off  client-first service probes",
		"off  default-credential checks (vendor defaults, stop on first hit)  (--safe)",
		"off  UDP service probes (DNS, NTP, SNMP, ...)  (--safe)",
		"--safe skips:",
		`profile "linux": 4 host(s) (10.0.0.0, 10.0.0.1, 10.0.0.2, 10.0.0.3)`,
		"ssh (package audit): user auditor, port 22",
		"password ******** from $GROMA_TEST_SSH_PASS",
		`profile "windows": 1 host(s) (10.0.1.9)`,
		"winrm (inventory): user CORP\\auditor, transport https, port 5986",
		"1 host(s) match no profile",
		"webhooks: https://hooks.example.com",
		"Resume:   automatic checkpoint",
		"Output:   sarif to out.sarif",
		"Fail-on:  high,kev: exit 2",
		"KEV/EPSS data is unavailable",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, testSecret) {
		t.Fatalf("the plan printed a secret:\n%s", out)
	}
}

func TestPlanCommandValidatesLikeScan(t *testing.T) {
	planTestEnv(t)
	if _, err := executeRoot(t, "plan", "--fail-on", "severe", "10.0.0.1"); err == nil {
		t.Error("an invalid --fail-on must fail the plan too")
	}
	resetScanState(t)
	if _, err := executeRoot(t, "plan"); err == nil {
		t.Error("a plan needs targets")
	}
	resetScanState(t)
	out, err := executeRoot(t, "plan", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 host(s)", "Credentials: none", "Resume:   none (single host)", "Output:   text to stdout", "Fail-on:  none"} {
		if !strings.Contains(out, want) {
			t.Errorf("single-host plan lacks %q:\n%s", want, out)
		}
	}
}
