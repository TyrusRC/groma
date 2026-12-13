//go:build unix

package history

import (
	"errors"
	"syscall"
)

// pidAlive probes pid with signal 0. EPERM means the process exists but is
// owned by someone else.
func pidAlive(pid int) (alive, known bool) {
	err := syscall.Kill(pid, 0)
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return true, true
	case errors.Is(err, syscall.ESRCH):
		return false, true
	default:
		return false, false
	}
}
