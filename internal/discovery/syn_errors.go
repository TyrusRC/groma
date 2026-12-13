package discovery

import "fmt"

// ErrSYNTargetUnsupported means the SYN scanner cannot handle this one
// target (an IPv6 address, a name with no A record, no IPv4 route) although
// raw sockets work: the caller falls back to connect for this host only and
// keeps SYN for the rest. It matches ErrSYNUnavailable under errors.Is.
var ErrSYNTargetUnsupported = fmt.Errorf("%w for this target", ErrSYNUnavailable)
