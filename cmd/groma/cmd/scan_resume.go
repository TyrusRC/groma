package cmd

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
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

// Content hashes of the loaded check set and compliance policy, set by
// runScan once both are loaded. They are part of the signature so editing a
// check or policy invalidates stale records instead of reusing them.
var (
	scanCheckSetHash string
	scanPolicyHash   string
)

// hashCheckSet returns a stable digest of the loaded checks' content,
// independent of load order.
func hashCheckSet(list []*checks.Check) (string, error) {
	sorted := append([]*checks.Check{}, list...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	raw, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// hashBytes returns the hex SHA-256 of data.
func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// scanSignature identifies the scan options that change what a host's
// result contains. A checkpoint written under different options is not
// reused: resuming a --fast scan into a full-range one would silently
// report the unscanned ports as clean.
//
// The --intel options are deliberately absent: KEV/EPSS enrichment runs
// once over the whole scan after per-host records are restored, so it
// never changes what a checkpointed host record contains.
func scanSignature() string {
	return fmt.Sprintf("v2|ports=%s|fast=%t|type=%s|udp=%t|creds=%t|tls=%t|sshalgos=%t"+
		"|checks=%s|checkset=%s|compliance=%s|policy=%s"+
		"|sshaudit=%t|sshport=%d|sshkh=%s|sshinsecure=%t"+
		"|winrm=%t|winrmhttp=%t|winrminsecure=%t|winrmport=%d|credscope=%s|appprobe=%t",
		scanPorts, scanFast, scanScanType, scanUDP, scanCheckDefaultCreds, scanTLSCheck, scanSSHAlgos,
		scanChecksDir, scanCheckSetHash, scanCompliancePath, scanPolicyHash,
		scanSSHAudit, scanSSHPort, scanSSHKnownHosts, scanSSHInsecureHostKey,
		scanWinRM, scanWinRMHTTP, scanWinRMInsecure, scanWinRMPort, scanCredScope, appProbeEnabled())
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
	// A crash can leave a torn final line with no newline; terminate it so
	// the next record starts on its own line instead of being glued to it.
	if err := terminateTornLine(path, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("repairing --resume file %s: %w", path, err)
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

// terminateTornLine writes a newline to f if the file at path is non-empty
// and does not end with one.
func terminateTornLine(path string, f *os.File) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	last := make([]byte, 1)
	if _, err := in.ReadAt(last, info.Size()-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	_, err = f.Write([]byte{'\n'})
	return err
}
