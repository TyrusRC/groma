package history

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	lockWait      = 10 * time.Second
	lockPollDelay = 20 * time.Millisecond

	// lockUnknownStaleAge applies to a lock with no readable owner (written
	// by an older groma, or caught between create and write) and to hosts
	// where process liveness cannot be checked.
	lockUnknownStaleAge = time.Minute

	// lockForeignStaleAge applies to a lock owned by another host, whose
	// PIDs cannot be probed. It also caps a lock whose PID was recycled by an
	// unrelated process: a groma write holds the lock for milliseconds.
	lockForeignStaleAge = 10 * time.Minute
)

// lockOwner is what a lock file records: "<pid> <hostname>".
type lockOwner struct {
	pid  int
	host string
}

func currentHost() string {
	host, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return strings.Join(strings.Fields(host), "_")
}

func parseLockOwner(data []byte) (lockOwner, bool) {
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return lockOwner{}, false
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return lockOwner{}, false
	}
	return lockOwner{pid: pid, host: fields[1]}, true
}

// lockIsStale decides whether an existing lock file was left by a dead
// process. A lock owned by this host is stale when its PID is gone; any
// other lock falls back to its age.
func lockIsStale(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	age := time.Since(info.ModTime())
	data, _ := os.ReadFile(path)
	owner, ok := parseLockOwner(data)
	if !ok {
		return age > lockUnknownStaleAge
	}
	if owner.host != currentHost() {
		return age > lockForeignStaleAge
	}
	alive, known := pidAlive(owner.pid)
	if !known {
		return age > lockUnknownStaleAge
	}
	if !alive {
		return true
	}
	return age > lockForeignStaleAge
}

// lock takes the directory lock file (O_EXCL create) and records the owner's
// PID and hostname in it. A lock whose owner is gone is removed.
func (s *Store) lock() (unlock func(), err error) {
	path := filepath.Join(s.dir, lockName)
	owner := fmt.Sprintf("%d %s\n", os.Getpid(), currentHost())
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
		if err == nil {
			_, writeErr := f.WriteString(owner)
			f.Close()
			if writeErr != nil {
				os.Remove(path)
				return nil, fmt.Errorf("locking history: %w", writeErr)
			}
			return func() { os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("locking history: %w", err)
		}
		if lockIsStale(path) {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("locking history: timed out waiting for another groma process")
		}
		time.Sleep(lockPollDelay)
	}
}
