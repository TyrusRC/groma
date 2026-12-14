package creds

import (
	"context"
	"errors"
	"sync"
)

// maxAttemptsPerAccount caps how many passwords are tried against any one
// account of a service whose accounts commonly lock out (SQL Server, LDAP /
// Active Directory, VNC). Domain lockout thresholds start at 5; staying
// below them keeps the control test from locking a real account.
const maxAttemptsPerAccount = 4

// capPerAccount keeps at most n pairs per user name (order preserved).
func capPerAccount(pairs []Pair, n int) []Pair {
	perUser := map[string]int{}
	out := make([]Pair, 0, len(pairs))
	for _, p := range pairs {
		if perUser[p.User] >= n {
			continue
		}
		perUser[p.User]++
		out = append(out, p)
	}
	return out
}

// negativeControlUser is the user name for a negative-control login: random,
// so the control can never count against (or lock) a real account.
func negativeControlUser() string { return "groma-" + randomToken() }

// ErrHostBudgetSpent is returned by HostBudget.Check when the host's
// default-credential budget for the service family is already used up by
// another port; nothing was sent.
var ErrHostBudgetSpent = errors.New("creds: default-credential budget for this service on this host already used on another port")

// HostBudget caps the default-credential pairs tried against one host per
// service family (ssh and sftp share accounts, and so do the same service
// on several ports) at maxPairsPerService in total, so a host exposing one
// service on many ports is never tried more often than on one. Use one per
// host; it is safe for concurrent use.
type HostBudget struct {
	mu   sync.Mutex
	used map[string]int
}

// NewHostBudget returns an empty budget for one host.
func NewHostBudget() *HostBudget { return &HostBudget{used: map[string]int{}} }

// Check is creds.Check within the host's family budget. Every pair handed to
// the checker is charged, whether or not the checker reaches it.
func (b *HostBudget) Check(ctx context.Context, service, host string, port int) (*Hit, error) {
	checker, ok := Lookup(service)
	if !ok {
		return nil, nil
	}
	pairs := PairsFor(service)
	if len(pairs) == 0 {
		return nil, nil
	}
	family := service
	if len(checker.Services) > 0 {
		family = checker.Services[0]
	}
	b.mu.Lock()
	remaining := maxPairsPerService - b.used[family]
	if remaining <= 0 {
		b.mu.Unlock()
		return nil, ErrHostBudgetSpent
	}
	if len(pairs) > remaining {
		pairs = pairs[:remaining]
	}
	b.used[family] += len(pairs)
	b.mu.Unlock()
	return checker.Check(ctx, host, port, pairs)
}
