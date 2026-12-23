package audit

import (
	"context"
	"sync"

	"github.com/masterzen/winrm"
	"testing"
	"time"
)

func TestNormalizeWindowsProduct(t *testing.T) {
	cases := map[string]string{
		"7-Zip 23.01 (x64)":           "7-zip",
		"Git":                         "git",
		"Mozilla Firefox (x64 en-US)": "mozilla firefox",
		"Notepad++ (64-bit x64)":      "notepad++",
		"  Google Chrome  ":           "google chrome",
		"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135": "microsoft visual c++ 2015-2022 redistributable",
		"VLC media player": "vlc media player",
	}
	for in, want := range cases {
		if got := normalizeWindowsProduct(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestParseWindowsInventory(t *testing.T) {
	out := "OS\tMicrosoft Windows Server 2019 Standard\t10.0.17763\r\n" +
		"PKG\t7-Zip 23.01 (x64)\t23.01\r\n" +
		"PKG\tGit\t2.43.0\r\n" +
		"PKG\t\t1.0\r\n" + // no name: skipped
		"PKG\tNoVersion\t\r\n" + // no version: skipped
		"garbage line\r\n"
	obs := parseWindowsInventory("10.0.0.9", out)
	if len(obs) != 3 {
		t.Fatalf("want OS + 2 products, got %+v", obs)
	}
	if obs[0].Product != "windows" || obs[0].Version != "10.0.17763" || obs[0].Protocol != "local" || obs[0].Host != "10.0.0.9" {
		t.Errorf("os observation: %+v", obs[0])
	}
	if obs[1].Product != "7-zip" || obs[1].Version != "23.01" || obs[2].Product != "git" || obs[2].Version != "2.43.0" {
		t.Errorf("product observations: %+v", obs[1:])
	}
}

func TestQueryWindowsRequiresCredentialsAndFailsFastOnUnreachable(t *testing.T) {
	if _, err := QueryWindows(context.Background(), "127.0.0.1", WinCredentials{}, WinOptions{}); err == nil {
		t.Error("missing credentials must be an error")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	// Port 1 on loopback refuses immediately: the audit must error, not hang.
	_, err := QueryWindows(ctx, "127.0.0.1", WinCredentials{User: "u", Password: "p"}, WinOptions{Port: 1, HTTP: true, Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("an unreachable WinRM endpoint must be an error")
	}
	if time.Since(start) > 8*time.Second {
		t.Errorf("took too long to fail: %v", time.Since(start))
	}
}

func TestNewWinRMParametersDoesNotShareState(t *testing.T) {
	before := winrm.DefaultParameters.TransportDecorator
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := newWinRMParameters(true, nil)
			if err != nil {
				t.Error(err)
				return
			}
			if p == winrm.DefaultParameters {
				t.Error("params must be a copy of the shared default")
			}
			if p.TransportDecorator() == nil {
				t.Error("nil transport")
			}
		}()
	}
	wg.Wait()
	if (before == nil) != (winrm.DefaultParameters.TransportDecorator == nil) {
		t.Error("shared DefaultParameters was mutated")
	}
	a, _ := newWinRMParameters(true, nil)
	b, _ := newWinRMParameters(true, nil)
	if a.TransportDecorator() == b.TransportDecorator() {
		t.Error("each host must get its own transport")
	}
}
