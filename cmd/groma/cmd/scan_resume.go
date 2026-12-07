package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

// hostRecord is one finished host in a --resume checkpoint file (one JSON
// object per line). It keeps what the later whole-scan steps need — the
// service observations for NVD and the open-port results for distro
// detection — so a resumed host behaves exactly like a freshly scanned one.
type hostRecord struct {
	Signature    string                 `json:"signature"`
	Host         string                 `json:"host"`
	Findings     core.Findings          `json:"findings"`
	Observations []checks.Observation   `json:"observations"`
	PortResults  []discovery.PortResult `json:"port_results"`
}

// scanSignature identifies the scan options that change what a host's
// result contains. A checkpoint written under different options is not
// reused: resuming a --fast scan into a full-range one would silently
// report the unscanned ports as clean.
func scanSignature() string {
	return fmt.Sprintf("v1|ports=%s|fast=%t|udp=%t|creds=%t|tls=%t|sshalgos=%t|sshaudit=%t|compliance=%t",
		scanPorts, scanFast, scanUDP, scanCheckDefaultCreds, scanTLSCheck, scanSSHAlgos, scanSSHAudit, scanCompliancePath != "")
}

// checkpoint appends finished hosts to a file as they complete, so an
// interrupted scan loses at most the hosts still in flight.
type checkpoint struct {
	mu   sync.Mutex
	f    *os.File
	sig  string
	done map[string]*hostRecord
}

// openCheckpoint loads path (if it exists) and opens it for appending.
// Records from a different scan signature are skipped, and a torn last line
// from a crash is ignored.
func openCheckpoint(path string) (*checkpoint, error) {
	cp := &checkpoint{sig: scanSignature(), done: map[string]*hostRecord{}}
	if in, err := os.Open(path); err == nil {
		skipped := 0
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024)
		for sc.Scan() {
			var rec hostRecord
			if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Host == "" {
				continue
			}
			if rec.Signature != cp.sig {
				skipped++
				continue
			}
			cp.done[rec.Host] = &rec
		}
		in.Close()
		if skipped > 0 {
			fmt.Fprintf(os.Stderr, "groma: --resume: ignoring %d checkpointed host(s) recorded with different scan options\n", skipped)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading --resume file %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening --resume file %s: %w", path, err)
	}
	cp.f = f
	return cp, nil
}

// add records a finished host. Errors are reported but never abort the scan:
// losing a checkpoint costs only a re-scan of that host.
func (cp *checkpoint) add(host string, findings core.Findings, hd *hostDiscovery) {
	rec := hostRecord{Signature: cp.sig, Host: host, Findings: findings, Observations: hd.observations, PortResults: hd.portResults}
	line, err := json.Marshal(rec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: --resume: cannot record %s: %v\n", host, err)
		return
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if _, err := cp.f.Write(append(line, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "groma: --resume: cannot record %s: %v\n", host, err)
	}
}

func (cp *checkpoint) close() { _ = cp.f.Close() }
