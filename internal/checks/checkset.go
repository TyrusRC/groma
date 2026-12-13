package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	embedded "github.com/TyrusRC/groma/checks"
)

// BundleManifestFile is the metadata file `groma update-checks` writes into
// an installed check directory. The loader ignores it (it is not YAML).
const BundleManifestFile = ".groma-bundle.json"

// BundleManifest describes an installed check bundle.
type BundleManifest struct {
	Version     string    `json:"version"`
	SHA256      string    `json:"sha256"`
	Source      string    `json:"source"`
	InstalledAt time.Time `json:"installed_at"`
	Count       int       `json:"count"`
}

// maxManifestBytes bounds the manifest read; it is a few hundred bytes.
const maxManifestBytes = 16 << 10

// ReadBundleManifest reads dir's bundle manifest. A missing manifest
// returns (nil, nil).
func ReadBundleManifest(dir string) (*BundleManifest, error) {
	f, err := os.Open(filepath.Join(dir, BundleManifestFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var m BundleManifest
	dec := json.NewDecoder(io.LimitReader(f, maxManifestBytes))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", BundleManifestFile, err)
	}
	return &m, nil
}

// DataDir returns groma's per-user data directory: $XDG_DATA_HOME/groma,
// else ~/.local/share/groma.
func DataDir() (string, error) {
	if x := os.Getenv("XDG_DATA_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "groma"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locating the home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "groma"), nil
}

// UserChecksDir is where `groma update-checks` installs downloaded checks
// and where the scan looks for them.
func UserChecksDir() (string, error) {
	d, err := DataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "checks"), nil
}

// LoadOptions selects the layers of a check set. Later layers override
// earlier ones by check ID: bundled < user dir < extra dir.
type LoadOptions struct {
	// Bundled is the embedded check FS and its root; nil means groma's own
	// embedded checks.
	Bundled     fs.FS
	BundledRoot string
	// UserDir is the update-checks install dir; "" skips it, and a
	// missing directory is not an error.
	UserDir string
	// ExtraDir is an explicit --checks path; "" skips it. It must exist.
	ExtraDir string
}

// CheckSet is a loaded, layered check set.
type CheckSet struct {
	Checks      []*Check
	Bundled     int
	User        int
	Extra       int
	Overridden  int    // checks replaced by a later layer with the same ID
	UserVersion string // version of the installed bundle, "" if none
	Hash        string // ContentHash of Checks
}

// LoadCheckSet loads the bundled checks, then the user dir, then the extra
// dir; a check in a later layer replaces an earlier one with the same ID.
// Every layer goes through the strict loader; a malformed user dir is an
// error (run `groma update-checks --rollback` to restore the previous set).
func LoadCheckSet(opts LoadOptions) (*CheckSet, error) {
	bundled, root := opts.Bundled, opts.BundledRoot
	if bundled == nil {
		bundled, root = embedded.Examples, "examples"
	}
	set := &CheckSet{}
	byID := map[string]int{}
	add := func(list []*Check) {
		for _, c := range list {
			if i, ok := byID[c.ID]; ok {
				set.Checks[i] = c
				set.Overridden++
				continue
			}
			byID[c.ID] = len(set.Checks)
			set.Checks = append(set.Checks, c)
		}
	}

	base, err := LoadChecksFS(bundled, root)
	if err != nil {
		return nil, fmt.Errorf("loading bundled checks: %w", err)
	}
	set.Bundled = len(base)
	add(base)

	if opts.UserDir != "" {
		info, statErr := os.Stat(opts.UserDir)
		switch {
		case errors.Is(statErr, fs.ErrNotExist):
		case statErr != nil:
			return nil, fmt.Errorf("user checks %s: %w", opts.UserDir, statErr)
		case !info.IsDir():
			return nil, fmt.Errorf("user checks %s: not a directory", opts.UserDir)
		default:
			user, err := LoadChecks(opts.UserDir)
			if err != nil {
				return nil, fmt.Errorf("loading user checks from %s (run `groma update-checks --rollback` to restore the previous set): %w", opts.UserDir, err)
			}
			set.User = len(user)
			add(user)
			if m, err := ReadBundleManifest(opts.UserDir); err == nil && m != nil {
				set.UserVersion = m.Version
			}
		}
	}

	if opts.ExtraDir != "" {
		extra, err := LoadChecks(opts.ExtraDir)
		if err != nil {
			return nil, fmt.Errorf("loading checks from %s: %w", opts.ExtraDir, err)
		}
		set.Extra = len(extra)
		add(extra)
	}

	set.Hash, err = ContentHash(set.Checks)
	if err != nil {
		return nil, fmt.Errorf("hashing check set: %w", err)
	}
	return set, nil
}

// Summary is a one-line description of the set for logs.
func (s *CheckSet) Summary() string {
	parts := []string{fmt.Sprintf("%d bundled", s.Bundled)}
	if s.User > 0 {
		user := fmt.Sprintf("%d user", s.User)
		if s.UserVersion != "" {
			user += " (bundle " + s.UserVersion + ")"
		}
		parts = append(parts, user)
	}
	if s.Extra > 0 {
		parts = append(parts, fmt.Sprintf("%d from --checks", s.Extra))
	}
	if s.Overridden > 0 {
		parts = append(parts, fmt.Sprintf("%d overridden by id", s.Overridden))
	}
	short := s.Hash
	if len(short) > 12 {
		short = short[:12]
	}
	return fmt.Sprintf("%d checks [%s], set sha256:%s", len(s.Checks), strings.Join(parts, ", "), short)
}

// ContentHash returns a stable SHA-256 digest of the checks' content,
// independent of load order: editing, adding or removing any check changes
// it. It is what a --resume signature should key on.
func ContentHash(list []*Check) (string, error) {
	sorted := append([]*Check{}, list...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	raw, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
