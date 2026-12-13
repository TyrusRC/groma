package updater

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// StateFileName holds the automatic-update bookkeeping in the data dir.
const StateFileName = "auto-update.json"

const (
	stateFilePerm     = 0o600
	maxStateFileBytes = 16 << 10
)

// AutoState records when automatic updates last ran, so a scan only touches
// the network once per interval.
type AutoState struct {
	// LastChecksSuccess is the last time the check bundle was confirmed
	// current (installed, unchanged, or not published).
	LastChecksSuccess time.Time `json:"last_checks_success,omitzero"`
	// LastChecksAttempt is the last time an update was tried, successful
	// or not; it backs off retries while the network is down.
	LastChecksAttempt time.Time `json:"last_checks_attempt,omitzero"`
	// LastVersionCheck is the last time the latest groma release was
	// queried; it bounds the "new version available" notice to once a day.
	LastVersionCheck time.Time `json:"last_version_check,omitzero"`
}

// LoadState reads the state file. A missing or malformed file is an empty
// state: the worst outcome is one extra update attempt.
func LoadState(dataDir string) AutoState {
	var st AutoState
	f, err := os.Open(filepath.Join(dataDir, StateFileName))
	if err != nil {
		return st
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, maxStateFileBytes)).Decode(&st); err != nil {
		return AutoState{}
	}
	return st
}

// SaveState writes the state file atomically (temp file + rename) with
// mode 0600, so two scans finishing together never leave a torn file.
func SaveState(dataDir string, st AutoState) error {
	if err := os.MkdirAll(dataDir, dirPerm); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, "."+StateFileName+".*.tmp")
	if err != nil {
		return fmt.Errorf("writing update state: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(stateFilePerm); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("writing update state: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("writing update state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("writing update state: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dataDir, StateFileName)); err != nil {
		cleanup()
		return fmt.Errorf("writing update state: %w", err)
	}
	return nil
}
