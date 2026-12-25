package exposure

import (
	"bufio"
	"context"
	"net"
	"regexp"
	"strings"
)

// The rsync daemon protocol (rsync(1) "CONNECTING TO AN RSYNC DAEMON",
// rsyncd.conf(5)). Only the module list is requested, and each listed module
// is named once to learn whether it asks for a password. No file is listed
// or transferred.

const (
	maxRsyncLines   = 200
	maxRsyncModules = 64
	maxRsyncChecked = 10
	maxRsyncLine    = 512
)

var rsyncModuleRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// RsyncAccess is what naming a module revealed.
type RsyncAccess int

const (
	RsyncDenied RsyncAccess = iota
	RsyncNeedsAuth
	RsyncOpen
)

// rsyncOpen connects, exchanges greetings and sends request.
func rsyncOpen(ctx context.Context, host string, port int, request string) (net.Conn, *bufio.Reader, error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}
	r := bufio.NewReader(conn)
	greeting, err := readLine(r, maxRsyncLine)
	if err == nil && !strings.HasPrefix(greeting, "@RSYNCD: ") {
		err = inconclusive("not an rsync daemon greeting")
	}
	if err == nil {
		// Protocol 30 needs no digest list in the client greeting.
		_, err = conn.Write([]byte("@RSYNCD: 30.0\n" + request + "\n"))
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, r, nil
}

// rsyncError classifies an @ERROR line.
func rsyncError(line string) error {
	if strings.Contains(line, "max connections") || strings.Contains(line, "lock file") {
		return inconclusive("rsync daemon is at its connection limit")
	}
	return nil
}

// RsyncModules returns the names the daemon lists to an anonymous client.
func RsyncModules(ctx context.Context, host string, port int) ([]string, error) {
	conn, r, err := rsyncOpen(ctx, host, port, "#list")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var modules []string
	for i := 0; i < maxRsyncLines && len(modules) < maxRsyncModules; i++ {
		line, err := readLine(r, maxRsyncLine)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "@RSYNCD: EXIT") {
			return modules, nil
		}
		if strings.HasPrefix(line, "@ERROR") {
			return nil, rsyncError(line)
		}
		// "name<spaces>\tcomment"; message-of-the-day lines have no tab.
		if name, _, ok := strings.Cut(line, "\t"); ok {
			if name = strings.TrimSpace(name); rsyncModuleRe.MatchString(name) {
				modules = append(modules, name)
			}
		}
	}
	return modules, nil
}

// RsyncModuleAccess names one module and reads whether the daemon lets an
// anonymous client in, then disconnects.
func RsyncModuleAccess(ctx context.Context, host string, port int, module string) (RsyncAccess, error) {
	if !rsyncModuleRe.MatchString(module) {
		return RsyncDenied, nil
	}
	conn, r, err := rsyncOpen(ctx, host, port, module)
	if err != nil {
		return RsyncDenied, err
	}
	defer conn.Close()
	for i := 0; i < maxRsyncLines; i++ {
		line, err := readLine(r, maxRsyncLine)
		if err != nil {
			return RsyncDenied, err
		}
		switch {
		case strings.HasPrefix(line, "@RSYNCD: OK"):
			return RsyncOpen, nil
		case strings.HasPrefix(line, "@RSYNCD: AUTHREQD"):
			return RsyncNeedsAuth, nil
		case strings.HasPrefix(line, "@ERROR"):
			return RsyncDenied, rsyncError(line)
		}
	}
	return RsyncDenied, inconclusive("no verdict from the rsync daemon")
}

// MaxRsyncChecked is how many listed modules are tried for anonymous access.
const MaxRsyncChecked = maxRsyncChecked
