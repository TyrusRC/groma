package cmd

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/creds"
	"github.com/TyrusRC/groma/internal/discovery"
)

// hostRecord is one finished host in a resume checkpoint file (one JSON
// object per line). It keeps what the later whole-scan steps need — the
// service observations for NVD and the open-port results for distro
// detection — so a resumed host behaves exactly like a freshly scanned one.
type hostRecord struct {
	Signature    string               `json:"signature"`
	Host         string               `json:"host"`
	Findings     core.Findings        `json:"findings"`
	Observations []checks.Observation `json:"observations"`
	// PortResults holds the open ports only; PortCounts tallies the rest
	// (format v4: older records listed every swept port).
	PortResults []discovery.PortResult `json:"port_results"`
	PortCounts  *portCounts            `json:"port_counts,omitempty"`
	// Inventory is the credentialed audit's package list, kept so a resumed
	// host still contributes to a CycloneDX SBOM. Absent in older
	// checkpoints and for hosts that were not audited.
	Inventory []checks.Observation `json:"inventory,omitempty"`
	// Address and OS are the report's host details (format v5).
	Address string             `json:"address,omitempty"`
	OS      *discovery.OSGuess `json:"os,omitempty"`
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
//
// The service and application rule data (the embedded services.yaml and
// apps.yaml plus any GROMA_SERVICES_FILE overlay) is in it by content hash,
// and the operator's SNMP communities only as a salted hash: a different
// rule set or community list identifies services differently.
func scanSignature() string {
	return fmt.Sprintf("v5|ports=%s|fast=%t|type=%s|udp=%t|creds=%t|tls=%t|sshalgos=%t"+
		"|checks=%s|checkset=%s|compliance=%s|policy=%s"+
		"|sshaudit=%t|sshport=%d|sshkh=%s|sshinsecure=%t"+
		"|winrm=%t|winrmhttp=%t|winrminsecure=%t|winrmport=%d|credscope=%s|appprobe=%t"+
		"|safe=%t|auth=%s|rules=%s|snmp=%s|zones=%s",
		scanPorts, scanFast, scanScanType, scanUDP, scanCheckDefaultCreds, scanTLSCheck, scanSSHAlgos,
		scanChecksDir, scanCheckSetHash, scanCompliancePath, scanPolicyHash,
		scanSSHAudit, scanSSHPort, scanSSHKnownHosts, scanSSHInsecureHostKey,
		scanWinRM, scanWinRMHTTP, scanWinRMInsecure, scanWinRMPort, scanCredScope, appProbeEnabled(),
		scanSafe, activeCreds.fingerprint(), discovery.RuleDataHash(), snmpCommunityHash(os.Getenv(creds.SNMPCommunityEnv)), os.Getenv(envDNSZones))
}

// snmpCommunityHash identifies the operator's SNMP community setting in the
// signature without writing it down: "none" when unset, else a short
// domain-separated SHA-256 of the value. Never the value itself.
func snmpCommunityHash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "none"
	}
	return hashBytes([]byte("groma-snmp-community\x00" + v))[:16]
}

// checkpointTarget is where the running scan records finished hosts: an
// explicit --resume file, or an automatic one under the data directory.
type checkpointTarget struct {
	path string
	auto bool
}

// scanCheckpoint is the running scan's checkpoint (nil = none).
var scanCheckpoint *checkpointTarget

// checkpointMaxAge: an automatic checkpoint untouched for longer is stale,
// ignored and pruned (the network has likely changed since).
const checkpointMaxAge = 14 * 24 * time.Hour

// checkpointDir is $XDG_DATA_HOME/groma/checkpoints (or
// ~/.local/share/groma/checkpoints).
func checkpointDir() (string, error) {
	d, err := checks.DataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "checkpoints"), nil
}

// autoCheckpointName names a scan's checkpoint by its normalised target set
// (sorted, de-duplicated hosts) and option signature, so re-running the same
// command finds it and any change of options starts a new one.
func autoCheckpointName(hosts []string, sig string) string {
	sorted := append([]string(nil), hosts...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, host := range sorted {
		h.Write([]byte(host))
		h.Write([]byte{'\n'})
	}
	h.Write([]byte{0})
	h.Write([]byte(sig))
	return hex.EncodeToString(h.Sum(nil))[:32] + ".jsonl"
}

// resolveCheckpoint picks the scan's checkpoint: an explicit --resume file
// always wins; otherwise every multi-host scan gets an automatic one (a
// staged plan is always multi-host). Problems with the automatic one warn
// and the scan runs without it.
func resolveCheckpoint(hosts []string, explicit string, fresh bool, now time.Time) (*checkpointTarget, error) {
	if explicit != "" {
		return &checkpointTarget{path: explicit}, nil
	}
	if len(hosts) < 2 {
		return nil, nil
	}
	dir, err := checkpointDir()
	if err == nil {
		err = ensurePrivateDir(dir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: WARNING: automatic resume unavailable: %v\n", err)
		return nil, nil
	}
	pruneStaleCheckpoints(dir, now)
	path := filepath.Join(dir, autoCheckpointName(hosts, scanSignature()))
	if fresh {
		if err := os.Remove(path); err == nil {
			fmt.Fprintln(os.Stderr, "groma: --fresh: discarded the previous checkpoint of this scan")
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("--fresh: removing checkpoint %s: %w", path, err)
		}
	}
	return &checkpointTarget{path: path, auto: true}, nil
}

// ensurePrivateDir creates dir (0700) and tightens an existing one; a
// symlink is refused rather than followed.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if info.Mode().Perm() != 0o700 {
		return os.Chmod(dir, 0o700)
	}
	return nil
}

// pruneStaleCheckpoints deletes automatic checkpoints older than
// checkpointMaxAge. Best effort.
func pruneStaleCheckpoints(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) <= checkpointMaxAge {
			continue
		}
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
}

// openScanCheckpoint opens the running scan's checkpoint and returns the
// hosts it restores. An unreadable explicit --resume file is reported and the
// scan continues without it (nothing restored, nothing recorded), like an
// unavailable automatic one.
func openScanCheckpoint(hosts []string) (*checkpoint, map[string]*hostRecord) {
	t := scanCheckpoint
	if t == nil {
		return nil, nil
	}
	cp, err := openCheckpoint(t.path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: WARNING: %v; continuing without a checkpoint\n", err)
		return nil, nil
	}
	resumed := map[string]*hostRecord{}
	for _, h := range hosts {
		if rec, ok := cp.done[h]; ok {
			resumed[h] = rec
		}
	}
	if len(resumed) > 0 {
		if t.auto {
			fmt.Fprintf(os.Stderr, "groma: resuming: %d of %d hosts already done (--fresh starts over)\n", len(resumed), len(hosts))
		} else {
			fmt.Fprintf(os.Stderr, "groma: --resume: %d host(s) restored from %s, %d to scan\n", len(resumed), t.path, len(hosts)-len(resumed))
		}
	}
	return cp, resumed
}

// finishCheckpoint deletes an automatic checkpoint once the scan finished
// every host; after an incomplete scan it is kept so the same command
// resumes and retries only the unfinished hosts.
func finishCheckpoint(t *checkpointTarget, incomplete bool, w io.Writer) {
	if t == nil || !t.auto {
		return
	}
	if incomplete {
		fmt.Fprintln(w, "groma: note: resume checkpoint kept; re-running the same command retries only the unfinished hosts (--fresh starts over)")
		return
	}
	if err := os.Remove(t.path); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(w, "groma: WARNING: removing finished checkpoint: %v\n", err)
	}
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
	cp := &checkpoint{sig: scanSignature()}
	done, skipped, err := readCheckpoint(path, cp.sig)
	if err != nil {
		return nil, err
	}
	cp.done = done
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "groma: resume: ignoring %d checkpointed host(s) recorded with different scan options\n", skipped)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint file %s: %w", path, err)
	}
	// A crash can leave a torn final line with no newline; terminate it so
	// the next record starts on its own line instead of being glued to it.
	if err := terminateTornLine(path, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("repairing checkpoint file %s: %w", path, err)
	}
	cp.f = f
	return cp, nil
}

// readCheckpoint loads the records of path written under sig (a missing
// file is empty). Records from another signature are counted in skipped;
// unparseable lines (a torn last line) are ignored.
func readCheckpoint(path, sig string) (map[string]*hostRecord, int, error) {
	done := map[string]*hostRecord{}
	in, err := os.Open(path)
	if os.IsNotExist(err) {
		return done, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("reading checkpoint file %s: %w", path, err)
	}
	defer in.Close()
	skipped := 0
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024)
	for sc.Scan() {
		var rec hostRecord
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Host == "" {
			continue
		}
		if rec.Signature != sig {
			skipped++
			continue
		}
		done[rec.Host] = &rec
	}
	if err := sc.Err(); err != nil {
		// Keep what was read: the hosts past the bad line are scanned again.
		fmt.Fprintf(os.Stderr, "groma: WARNING: resume: checkpoint %s read only in part (%v); the hosts after that point will be scanned again\n", path, err)
	}
	return done, skipped, nil
}

// add records a finished host. Errors are reported but never abort the scan:
// losing a checkpoint costs only a re-scan of that host.
func (cp *checkpoint) add(host string, findings core.Findings, hd *hostDiscovery) {
	counts := hd.counts
	rec := hostRecord{Signature: cp.sig, Host: host, Findings: findings, Observations: hd.observations, PortResults: openPortsOnly(hd.portResults), PortCounts: &counts, Inventory: hd.inventory, Address: hd.address, OS: hd.osGuess}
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

// openPortsOnly returns the open entries of results (already the case once
// a host's discovery has compacted them).
func openPortsOnly(results []discovery.PortResult) []discovery.PortResult {
	out := make([]discovery.PortResult, 0, len(results))
	for _, r := range results {
		if r.Open {
			out = append(out, r)
		}
	}
	return out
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
