//go:build !linux

package discovery

import (
	"context"
	"errors"
)

// ErrSYNUnavailable means a raw-socket SYN scan cannot run here.
var ErrSYNUnavailable = errors.New("SYN scan unavailable")

// ScanSYN is Linux-only; elsewhere callers fall back to the connect scanner.
func (s *Scanner) ScanSYN(ctx context.Context, host string, ports []int) ([]PortResult, error) {
	return nil, ErrSYNUnavailable
}

// RawSocketsAvailable is always false off Linux: there is no SYN scanner.
func RawSocketsAvailable() bool { return false }
