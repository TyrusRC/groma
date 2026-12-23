package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/nvd"
	"github.com/TyrusRC/groma/internal/plan"
	"github.com/TyrusRC/groma/internal/targets"
)

type failingNVD struct{ asked int }

func (f *failingNVD) QueryByCPE(context.Context, string) ([]nvd.CVEMatch, error) {
	f.asked++
	return nil, errors.New("HTTP 503")
}

// A host whose CVE lookup failed, or never ran because the scan was
// interrupted after its analysis, must not read as complete.
func TestUnfinishedNVDLookupIsAGapOnTheHost(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		port := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_9.9", kexInit(strictKex, aesGCMOnly, "hmac-sha2-256")))
		silent := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-unknown", kexInit(strictKex, aesGCMOnly, "hmac-sha2-256")))
		resetScanState(t)
		fastResilience(t)
		scanPorts, scanSafe = joinPorts([]int{port, silent}, 2), true
		applySafeMode()
		scanCheckpoint = nil
		scanNVD, scanNoDistro = true, true

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client := &failingNVD{}
		old := newNVDQuerier
		t.Cleanup(func() { newNVDQuerier = old })
		newNVDQuerier = func() nvdQuerier {
			if interrupted {
				cancel()
			}
			return client
		}
		fs, incomplete := scanTargets(ctx, []string{"127.0.0.1"}, []*checks.Check{})
		if got := gapModules(port); got != "nvd" || !incomplete {
			t.Errorf("interrupted=%v: want an nvd gap and an incomplete scan, got %q, %v", interrupted, got, incomplete)
		}
		if got := gapModules(silent); got != "" {
			t.Errorf("interrupted=%v: a service with nothing to look up has no gap, got %q", interrupted, got)
		}
		if len(scanHosts) != 1 || !scanHosts[0].Incomplete {
			t.Errorf("interrupted=%v: the host must be incomplete: %+v", interrupted, scanHosts)
		}
		if findingOf(fs, coverageGapFindingID, port) == nil {
			t.Errorf("interrupted=%v: want a coverage-gap finding", interrupted)
		}
		if interrupted && client.asked != 0 {
			t.Error("an interrupted scan must not query NVD")
		}
	}
}

// Analysis of a host the staged scan got no answer from (SNMP, a forced audit)
// must reach the pinned address and honour --exclude.
func TestStagedSilentHostKeepsItsPin(t *testing.T) {
	f := newFakeStagedEngine(map[string]string{"localhost": "silent"})
	eng := f.engine()
	eng.udp = nil
	p := plan.Plan{StagedProbePorts: []int{22}, TriageHostConcurrency: 1}
	pins := discovery.NewPinCache()
	ctx := discovery.WithPinCache(context.Background(), pins)
	out, _, _ := runStaged(ctx, []string{"localhost"}, p, []int{1}, 1, eng)
	hd := out["localhost"]
	if hd == nil || !hd.pin.IsValid() || hd.address != hd.pin.Addr().String() {
		t.Fatalf("a silent host must keep its pinned address: %+v", hd)
	}

	ex, err := targets.ParseExclusion([]string{"127.0.0.0/8", "::1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pins = discovery.NewPinCache()
	pins.Excluded = ex.ContainsAddr
	out, _, incomplete := runStaged(discovery.WithPinCache(context.Background(), pins), []string{"localhost"}, p, []int{1}, 1, eng)
	if out["localhost"] != nil || !incomplete {
		t.Errorf("an excluded address must not reach the analysis: %+v", out["localhost"])
	}
}
