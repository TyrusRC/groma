// Package history keeps a local record of completed scans so later scans can
// be diffed against earlier ones (new/resolved findings, trends) without the
// user having to manage report files.
//
// Storage is one append-only JSON-lines file per target set under
// $XDG_DATA_HOME/groma/history (default ~/.local/share/groma/history). The
// directory is 0700 and the files 0600. Writes are serialised across
// processes with a lock file; retention rewrites go through a temp file and
// an atomic rename. Reads tolerate corrupt, torn or oversized lines.
package history

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

const (
	// DefaultKeep is how many scans are retained per target set.
	DefaultKeep = 50

	// MaxFindingsPerEntry bounds one stored scan; findings beyond it are
	// dropped (lowest priority first, since reports are priority-sorted)
	// and the entry is flagged Truncated.
	MaxFindingsPerEntry = 20000

	// maxLineBytes bounds one stored line on read; a longer line is skipped
	// as corrupt instead of exhausting memory.
	maxLineBytes = 64 << 20

	dirMode  = 0o700
	fileMode = 0o600

	fileSuffix = ".jsonl"
	lockName   = ".lock"
)

// Finding is a stored finding: the core.Finding JSON plus its fingerprint.
// Embedding keeps the on-disk shape a superset of core.Finding.
type Finding struct {
	core.Finding
	Fingerprint string `json:"fingerprint"`
}

// Entry is one stored scan.
type Entry struct {
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	Targets       []string  `json:"targets"`
	TargetKey     string    `json:"target_key"`
	OptionsDigest string    `json:"options_digest,omitempty"`
	Incomplete    bool      `json:"incomplete,omitempty"`
	Truncated     bool      `json:"truncated,omitempty"`
	KEVChecked    bool      `json:"kev_checked,omitempty"`
	DurationMS    int64     `json:"duration_ms,omitempty"`
	Counts        Counts    `json:"counts"`
	Findings      []Finding `json:"findings"`
}

// Counts are per-severity totals plus the KEV count.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	KEV      int `json:"kev"`
	Total    int `json:"total"`
}

// Fingerprint identifies an issue at a place across scans:
// host|port|proto|type|product, hashed to a short stable hex string.
func Fingerprint(f *core.Finding) string {
	key := fmt.Sprintf("%s|%d|%s|%s|%s", f.Host, f.Port, f.Protocol, f.Type, f.Product)
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// TargetKey is a stable identifier of a set of target specs, independent of
// order, case, duplicates, separators (commas, whitespace, newlines) and the
// spelling of IP literals and CIDRs. See normalizeTargets.
func TargetKey(targets []string) string {
	sum := sha256.Sum256([]byte(strings.Join(normalizeTargets(targets), "\n")))
	return hex.EncodeToString(sum[:6])
}

// legacyTargetKey is the pre-normalization key: the specs exactly as typed,
// lowercased and de-duplicated. Stores written by older versions are filed
// under it, so reads still consult it.
func legacyTargetKey(targets []string) string {
	seen := map[string]bool{}
	norm := make([]string, 0, len(targets))
	for _, t := range targets {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			norm = append(norm, t)
		}
	}
	sort.Strings(norm)
	sum := sha256.Sum256([]byte(strings.Join(norm, "\n")))
	return hex.EncodeToString(sum[:6])
}

// normalizeTargets splits specs on commas/whitespace, canonicalises IP
// literals and CIDRs (CIDRs become their masked network), lowercases
// everything else, then sorts and de-duplicates.
func normalizeTargets(targets []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, spec := range targets {
		for _, tok := range strings.FieldsFunc(spec, func(r rune) bool {
			return r == ',' || unicode.IsSpace(r)
		}) {
			tok = canonicalTarget(tok)
			if tok != "" && !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	sort.Strings(out)
	return out
}

func canonicalTarget(tok string) string {
	if _, network, err := net.ParseCIDR(tok); err == nil {
		return network.String()
	}
	if ip := net.ParseIP(tok); ip != nil {
		return ip.String()
	}
	return strings.ToLower(tok)
}

// NewEntry builds an Entry from a finished scan report.
func NewEntry(rep *reporting.Report, optionsDigest string, incomplete bool) *Entry {
	ts := rep.GeneratedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	ts = ts.UTC()
	e := &Entry{
		ID:            newID(ts),
		Timestamp:     ts,
		Targets:       append([]string{}, rep.Targets...),
		TargetKey:     TargetKey(rep.Targets),
		OptionsDigest: optionsDigest,
		Incomplete:    incomplete,
		KEVChecked:    rep.KEVChecked,
		DurationMS:    rep.DurationMS,
		Findings:      []Finding{},
	}
	for _, f := range rep.Findings {
		if f == nil {
			continue
		}
		e.Counts.add(f)
		if len(e.Findings) >= MaxFindingsPerEntry {
			e.Truncated = true
			continue
		}
		e.Findings = append(e.Findings, Finding{Finding: *f, Fingerprint: Fingerprint(f)})
	}
	return e
}

func (c *Counts) add(f *core.Finding) {
	c.Total++
	if f.KEV {
		c.KEV++
	}
	switch f.Severity {
	case core.SeverityCritical:
		c.Critical++
	case core.SeverityHigh:
		c.High++
	case core.SeverityMedium:
		c.Medium++
	case core.SeverityLow:
		c.Low++
	default:
		c.Info++
	}
}

// Report converts the entry to a report for diffing and display.
func (e *Entry) Report() *reporting.Report {
	fs := make(core.Findings, 0, len(e.Findings))
	for i := range e.Findings {
		f := e.Findings[i].Finding
		fs = append(fs, &f)
	}
	r := reporting.NewReport(e.Targets, fs, time.Duration(e.DurationMS)*time.Millisecond)
	r.GeneratedAt = e.Timestamp
	r.KEVChecked = e.KEVChecked
	r.Incomplete = e.Incomplete
	return r
}

func newID(ts time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return ts.Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// DefaultDir returns the history directory, honouring XDG_DATA_HOME.
func DefaultDir() (string, error) {
	if base := os.Getenv("XDG_DATA_HOME"); base != "" && filepath.IsAbs(base) {
		return filepath.Join(base, "groma", "history"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locating history directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "groma", "history"), nil
}

// Store is a history directory.
type Store struct {
	dir string
}

// Open returns a Store rooted at dir, creating it (0700) if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("creating history directory %s: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// OpenDefault opens the store at DefaultDir.
func OpenDefault() (*Store, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, err
	}
	return Open(dir)
}

func (s *Store) path(targetKey string) string {
	return filepath.Join(s.dir, targetKey+fileSuffix)
}

// Save appends e and then trims its target set to the newest keep scans
// (keep <= 0 means DefaultKeep).
func (s *Store) Save(e *Entry, keep int) error {
	if e == nil || e.ID == "" || !validKey(e.TargetKey) {
		return errors.New("history: invalid entry")
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encoding history entry: %w", err)
	}
	if len(line) > maxLineBytes {
		return fmt.Errorf("history entry too large (%d bytes)", len(line))
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	path := s.path(e.TargetKey)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, fileMode)
	if err != nil {
		return fmt.Errorf("opening history file: %w", err)
	}
	// A crash can leave a torn final line without a newline; start on a fresh line.
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		if !endsWithNewline(path) {
			line = append([]byte{'\n'}, line...)
		}
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		f.Close()
		return fmt.Errorf("writing history: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing history: %w", err)
	}
	_, err = s.trimLocked(e.TargetKey, keep)
	return err
}

func endsWithNewline(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()
	var b [1]byte
	if _, err := f.ReadAt(b[:], mustSize(f)-1); err != nil {
		return true
	}
	return b[0] == '\n'
}

func mustSize(f *os.File) int64 {
	info, err := f.Stat()
	if err != nil {
		return 0
	}
	return info.Size()
}

// validKey guards against path traversal through a crafted target key.
func validKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for _, r := range k {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// readFile parses one history file, skipping corrupt or oversized lines.
// skipped is the number of lines ignored.
func readFile(path string) (entries []*Entry, skipped int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, tooLong, readErr := readLine(r)
		if len(line) > 0 || tooLong {
			var e Entry
			if tooLong || json.Unmarshal(line, &e) != nil || e.ID == "" || !validKey(e.TargetKey) {
				skipped++
			} else {
				entries = append(entries, &e)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return entries, skipped, nil
			}
			return entries, skipped, readErr
		}
	}
}

// readLine reads one line of at most maxLineBytes; the rest of a longer line
// is discarded and tooLong is set.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return line, tooLong, err
		}
		if !tooLong {
			if len(line)+len(chunk) > maxLineBytes {
				tooLong = true
				line = nil
			} else {
				line = append(line, chunk...)
			}
		}
		if !isPrefix {
			return line, tooLong, nil
		}
	}
}

// List returns every stored scan, oldest first. Corrupt lines are skipped.
func (s *Store) List() ([]*Entry, error) {
	names, err := filepath.Glob(filepath.Join(s.dir, "*"+fileSuffix))
	if err != nil {
		return nil, err
	}
	var all []*Entry
	for _, name := range names {
		es, _, err := readFile(name)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Base(name), err)
		}
		all = append(all, es...)
	}
	sortEntries(all)
	return all, nil
}

// ForTarget returns the stored scans of one target set, oldest first.
func (s *Store) ForTarget(targetKey string) ([]*Entry, error) {
	if !validKey(targetKey) {
		return nil, fmt.Errorf("invalid target key %q", targetKey)
	}
	es, _, err := readFile(s.path(targetKey))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sortEntries(es)
	return es, nil
}

// ForTargets returns the stored scans of a set of target specs, oldest
// first: those filed under the normalized key plus any filed by older
// versions under the legacy as-typed key, so existing history is not orphaned.
func (s *Store) ForTargets(targets []string) ([]*Entry, error) {
	keys := []string{TargetKey(targets)}
	if legacy := legacyTargetKey(targets); legacy != keys[0] {
		keys = append(keys, legacy)
	}
	var all []*Entry
	for _, key := range keys {
		es, err := s.ForTarget(key)
		if err != nil {
			return nil, err
		}
		all = append(all, es...)
	}
	sortEntries(all)
	return all, nil
}

// LatestFor is Latest for a set of target specs, falling back to the legacy
// key when nothing is stored under the normalized one. When optionsDigest is
// set only scans run with the same options qualify: a baseline scanned with
// other ports or checks would read every finding outside the overlap as new
// or resolved, firing spurious --fail-on-new gates and new-high webhooks.
// Entries saved before options were recorded (empty digest) still qualify,
// so upgrading does not orphan the existing baseline.
func (s *Store) LatestFor(targets []string, optionsDigest string, includeIncomplete bool) (*Entry, error) {
	es, err := s.ForTargets(targets)
	if err != nil {
		return nil, err
	}
	for i := len(es) - 1; i >= 0; i-- {
		if optionsDigest != "" && es[i].OptionsDigest != "" && es[i].OptionsDigest != optionsDigest {
			continue
		}
		if includeIncomplete || !es[i].Incomplete {
			return es[i], nil
		}
	}
	return nil, nil
}

func sortEntries(es []*Entry) {
	sort.SliceStable(es, func(i, j int) bool {
		if !es[i].Timestamp.Equal(es[j].Timestamp) {
			return es[i].Timestamp.Before(es[j].Timestamp)
		}
		return es[i].ID < es[j].ID
	})
}

// Latest returns the newest scan of a target set, or nil when there is none.
// Incomplete scans are skipped unless includeIncomplete is set: a partial
// scan as baseline would report every unscanned finding as resolved.
func (s *Store) Latest(targetKey string, includeIncomplete bool) (*Entry, error) {
	es, err := s.ForTarget(targetKey)
	if err != nil {
		return nil, err
	}
	for i := len(es) - 1; i >= 0; i-- {
		if includeIncomplete || !es[i].Incomplete {
			return es[i], nil
		}
	}
	return nil, nil
}

// Get finds a scan by full ID or unique ID prefix.
func (s *Store) Get(id string) (*Entry, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("empty scan id")
	}
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	var match *Entry
	for _, e := range all {
		if e.ID == id {
			return e, nil
		}
		if strings.HasPrefix(e.ID, id) {
			if match != nil {
				return nil, fmt.Errorf("scan id prefix %q is ambiguous", id)
			}
			match = e
		}
	}
	if match == nil {
		return nil, fmt.Errorf("no scan with id %q", id)
	}
	return match, nil
}

// Prune trims every target set to the newest keep scans and returns how
// many scans were removed.
func (s *Store) Prune(keep int) (int, error) {
	if keep <= 0 {
		keep = DefaultKeep
	}
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	names, err := filepath.Glob(filepath.Join(s.dir, "*"+fileSuffix))
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, name := range names {
		key := strings.TrimSuffix(filepath.Base(name), fileSuffix)
		if !validKey(key) {
			continue
		}
		n, err := s.trimLocked(key, keep)
		if err != nil {
			return removed, err
		}
		removed += n
	}
	return removed, nil
}

// trimLocked rewrites a target file to its newest keep entries (dropping
// corrupt lines) via temp file + atomic rename. Caller holds the lock.
func (s *Store) trimLocked(key string, keep int) (int, error) {
	path := s.path(key)
	es, skipped, err := readFile(path)
	if err != nil {
		return 0, fmt.Errorf("reading history file: %w", err)
	}
	if len(es) <= keep && skipped == 0 {
		return 0, nil
	}
	sortEntries(es)
	removed := 0
	if len(es) > keep {
		removed = len(es) - keep
		es = es[removed:]
	}
	tmp, err := os.CreateTemp(s.dir, ".trim-*")
	if err != nil {
		return 0, fmt.Errorf("trimming history: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(tmpName) }
	if err := tmp.Chmod(fileMode); err != nil {
		cleanup()
		return 0, err
	}
	w := bufio.NewWriter(tmp)
	for _, e := range es {
		line, err := json.Marshal(e)
		if err != nil {
			cleanup()
			return 0, err
		}
		w.Write(line)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return 0, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return 0, fmt.Errorf("trimming history: %w", err)
	}
	return removed, nil
}
