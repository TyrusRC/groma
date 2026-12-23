// Package audit implements groma's credentialed/local check pass — the
// other half of what makes a scanner "Nessus-class": SSH into a host,
// enumerate its installed packages, and feed (name, version) pairs
// through the SAME version-match engine (internal/checks) that drives
// groma's remote, unauthenticated checks.
//
// This is deliberately NOT a second matching engine. A credentialed check
// is a different INPUT SOURCE for an Observation (internal/checks), not a
// different kind of check — the laziness win here is recognizing that and
// not building parallel YAML/version-comparison logic for it. Each
// observation records its package ecosystem (dpkg/rpm/apk/pacman) and
// distro, so the check engine compares the full package version with the
// right comparator, resolves package names to products ("openssh-server"
// → OpenSSH) and marks an upstream-range match on a backporting distro as
// unconfirmed rather than proven.
//
// Scope: Linux targets only, via dpkg (Debian/Ubuntu) or rpm (RHEL/
// CentOS/Fedora) package queries over SSH. Windows/WinRM and other Linux
// package managers (pacman, apk, ...) are a parser addition, not an
// architecture change — add a probe function and a case in Query, nothing
// else moves.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/discovery"
)

// Credentials for an SSH credentialed audit. Populated from environment
// variables ONLY — never from a CLI flag, which would leak a secret into
// the process list and shell history. See CredentialsFromEnv.
type Credentials struct {
	User                 string
	Password             string // GROMA_SSH_PASSWORD
	PrivateKeyPath       string // GROMA_SSH_KEY
	PrivateKeyPassphrase string // GROMA_SSH_KEY_PASSPHRASE
}

// CredentialsFromEnv reads SSH credentials from environment variables.
// GROMA_SSH_USER is required for an audit to run; everything else is
// optional (an SSH agent, if reachable via SSH_AUTH_SOCK, needs neither
// a password nor a key path from groma at all — the preferred mode).
func CredentialsFromEnv() Credentials {
	return Credentials{
		User:                 os.Getenv("GROMA_SSH_USER"),
		Password:             os.Getenv("GROMA_SSH_PASSWORD"),
		PrivateKeyPath:       os.Getenv("GROMA_SSH_KEY"),
		PrivateKeyPassphrase: os.Getenv("GROMA_SSH_KEY_PASSPHRASE"),
	}
}

// Options for an SSH credentialed audit run.
type Options struct {
	Port int // default 22

	// KnownHostsPath points at an OpenSSH-format known_hosts file used to
	// verify the target's host key. Empty = "~/.ssh/known_hosts". A host
	// not in it is REJECTED by default (fail closed) — set
	// InsecureSkipHostKeyVerify to bypass for a first-connect/lab target,
	// same trade-off as `ssh -o StrictHostKeyChecking=no`, opt-in only.
	KnownHostsPath            string
	InsecureSkipHostKeyVerify bool

	DialTimeout time.Duration // default 10s
}

func (o Options) withDefaults() Options {
	if o.Port == 0 {
		o.Port = 22
	}
	if o.DialTimeout == 0 {
		o.DialTimeout = 10 * time.Second
	}
	return o
}

// Dial opens an authenticated SSH connection to host, using the same
// credential/host-key policy as Query. Exported so other credentialed
// passes (internal/compliance) can share one connection across many
// commands instead of paying a fresh handshake per command.
func Dial(ctx context.Context, host string, creds Credentials, opts Options) (*ssh.Client, error) {
	opts = opts.withDefaults()

	hostKeyCB, err := hostKeyCallback(opts)
	if err != nil {
		return nil, fmt.Errorf("audit: host key verification: %w", err)
	}

	// Without host key verification a man-in-the-middle would receive a
	// password in clear, so password authentication is never offered then.
	passwordDropped := opts.InsecureSkipHostKeyVerify && creds.Password != ""
	if passwordDropped {
		creds.Password = ""
	}
	auths, closeAgent, err := authMethods(creds)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	// The agent is only consulted during the handshake below; holding its
	// socket open for the life of the client leaked one fd per host.
	defer closeAgent()
	if len(auths) == 0 && passwordDropped {
		return nil, fmt.Errorf("audit: refusing SSH password authentication without host key verification; use a key or verify host keys")
	}
	if len(auths) == 0 {
		return nil, fmt.Errorf("audit: no credentials available (set GROMA_SSH_USER and either GROMA_SSH_PASSWORD, GROMA_SSH_KEY, or run an ssh-agent)")
	}
	if creds.User == "" {
		return nil, fmt.Errorf("audit: GROMA_SSH_USER is not set")
	}

	conf := &ssh.ClientConfig{
		User:            creds.User,
		Auth:            auths,
		HostKeyCallback: hostKeyCB,
		Timeout:         opts.DialTimeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer cancel()
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", opts.Port))
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", discovery.PinnedAddr(ctx, addr))
	if err != nil {
		return nil, fmt.Errorf("audit: dialing %s: %w", addr, err)
	}
	// ClientConfig.Timeout covers only the TCP dial, which we do ourselves;
	// without a deadline a server that accepts and then stalls the
	// handshake would hang this host's analysis forever.
	if err := conn.SetDeadline(time.Now().Add(opts.DialTimeout)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("audit: setting handshake deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, conf)
	interrupted := !stop()
	if err != nil {
		conn.Close()
		if interrupted {
			return nil, fmt.Errorf("audit: SSH handshake with %s: %w", addr, ctx.Err())
		}
		return nil, fmt.Errorf("audit: SSH handshake with %s: %w", addr, err)
	}
	if interrupted {
		sshConn.Close()
		return nil, fmt.Errorf("audit: SSH handshake with %s: %w", addr, ctx.Err())
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		sshConn.Close()
		return nil, fmt.Errorf("audit: clearing handshake deadline: %w", err)
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// Query SSHes into host and returns one checks.Observation per installed
// package it could enumerate. Protocol is always "local" on the returned
// observations (distinguishes a credentialed hit from a network
// one in reporting) and Port is 0 (not meaningful for a package).
func Query(ctx context.Context, host string, creds Credentials, opts Options) ([]checks.Observation, error) {
	client, err := Dial(ctx, host, creds, opts)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	pkgs, pm, err := queryPackages(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("audit: %s: %w", host, err)
	}
	distro := queryDistro(ctx, client)

	obs := make([]checks.Observation, 0, len(pkgs))
	for name, version := range pkgs {
		obs = append(obs, checks.Observation{
			Host:      host,
			Protocol:  "local",
			Product:   name,
			Version:   version,
			Source:    checks.SourcePackage,
			Ecosystem: pm,
			Distro:    distro,
		})
	}
	return obs, nil
}

// authMethods builds, in priority order: an explicit private key, an
// explicit password, then a running ssh-agent. All available methods are
// offered to the server (standard SSH client behavior) rather than
// guessing which one the server wants. The returned closer releases the
// agent socket (a no-op when no agent was used) and must be called once
// authentication is over.
func authMethods(creds Credentials) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	closer := func() {}

	if creds.PrivateKeyPath != "" {
		keyBytes, err := os.ReadFile(creds.PrivateKeyPath)
		if err != nil {
			return nil, closer, fmt.Errorf("reading private key %s: %w", creds.PrivateKeyPath, err)
		}
		var signer ssh.Signer
		if creds.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(creds.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, closer, fmt.Errorf("parsing private key %s: %w", creds.PrivateKeyPath, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if creds.Password != "" {
		methods = append(methods, ssh.Password(creds.Password))
	}

	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if agentConn, err := net.Dial("unix", sock); err == nil {
			ag := agent.NewClient(agentConn)
			methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
			var once sync.Once
			closer = func() { once.Do(func() { agentConn.Close() }) }
		}
	}

	return methods, closer, nil
}

// hostKeyCallback builds a knownhosts-backed verifier by default (fails
// closed on an unrecognized or changed host key — the same property TLS
// verification gives HTTPS). InsecureSkipHostKeyVerify is an explicit,
// loud opt-out for a first-connect or lab target.
func hostKeyCallback(opts Options) (ssh.HostKeyCallback, error) {
	if opts.InsecureSkipHostKeyVerify {
		fmt.Fprintln(os.Stderr, "groma: WARNING: SSH host key verification disabled (--ssh-insecure-host-key) — vulnerable to MITM, use only against a known lab/first-connect target")
		return ssh.InsecureIgnoreHostKey(), nil
	}
	path := opts.KnownHostsPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolving home directory for known_hosts: %w", err)
		}
		path = home + "/.ssh/known_hosts"
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("loading known_hosts %s (pass --ssh-insecure-host-key to bypass for a trusted lab target): %w", path, err)
	}
	return cb, nil
}

// queryPackages runs ONE fixed, non-interpolated command per package
// manager probe — never a string built from caller input, so there is no
// command-injection surface. Probed in order: dpkg (Debian/Ubuntu), rpm
// (RHEL/CentOS/Fedora/SUSE — SUSE is rpm-based, so zypper needs no
// separate probe), apk (Alpine), pacman (Arch). The first probe that
// returns output wins; a manager absent on the host exits non-zero and is
// skipped. The returned manager name is the checks ecosystem whose
// comparator orders the versions.
func queryPackages(ctx context.Context, client *ssh.Client) (map[string]string, string, error) {
	// dpkg: only packages in state "ii" (installed); a removed package
	// whose config files remain ("rc") still has a version and would
	// otherwise be reported as vulnerable. ${Version} keeps the epoch.
	if out, err := runCommand(ctx, client, `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null`); err == nil && strings.TrimSpace(out) != "" {
		return parseDpkgList(out), checks.EcosystemDpkg, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", ctxErr
	}
	// rpm: include the epoch when set ("1:2.4.57-5.el9"), as rpm itself
	// compares it first.
	if out, err := runCommand(ctx, client, `rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' 2>/dev/null`); err == nil && strings.TrimSpace(out) != "" {
		return parsePackageList(out), checks.EcosystemRPM, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", ctxErr
	}
	if out, err := runCommand(ctx, client, `apk info -v 2>/dev/null`); err == nil && strings.TrimSpace(out) != "" {
		return parseApkList(out), checks.EcosystemApk, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", ctxErr
	}
	if out, err := runCommand(ctx, client, `pacman -Q 2>/dev/null`); err == nil && strings.TrimSpace(out) != "" {
		return parsePacmanList(out), checks.EcosystemPacman, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", ctxErr
	}
	return nil, "", fmt.Errorf("no supported package manager found (tried dpkg-query, rpm, apk, pacman)")
}

// queryDistro reads /etc/os-release and returns "<ID>:<VERSION_ID>"
// (e.g. "ubuntu:22.04"), the key distro-specific affected ranges are
// written against. "" if it can't be read — the audit still runs, only
// distro-specific ranges are skipped.
func queryDistro(ctx context.Context, client *ssh.Client) string {
	out, err := runCommand(ctx, client, `cat /etc/os-release 2>/dev/null`)
	if err != nil {
		return ""
	}
	return parseOSRelease(out)
}

// parseOSRelease extracts ID and VERSION_ID from os-release content. The
// values are untrusted (they come from the audited host), so only a
// conservative character set is kept.
func parseOSRelease(raw string) string {
	var id, version string
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		value = sanitizeOSReleaseValue(strings.Trim(value, `"'`))
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			version = value
		}
	}
	if id == "" {
		return ""
	}
	if version == "" {
		return id
	}
	return id + ":" + version
}

func sanitizeOSReleaseValue(v string) string {
	v = strings.ToLower(v)
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// maxCommandOutput caps what one audit command may return. A package list
// is a few hundred KiB; the cap stops a hostile or broken host from
// streaming unbounded output into scanner memory.
const maxCommandOutput = 8 << 20

var errOutputTooLarge = errors.New("command output exceeded the size limit")

// limitedBuffer is an io.Writer that keeps at most limit bytes and fails
// once more arrive, so the remote command sees a write error.
type limitedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len()+len(p) > w.limit {
		w.exceeded = true
		return 0, errOutputTooLarge
	}
	return w.buf.Write(p)
}

// runCommand runs cmd in a fresh session, honouring ctx (the session is
// closed when ctx ends, which unblocks the wait) and capping combined
// output at maxCommandOutput.
func runCommand(ctx context.Context, client *ssh.Client, cmd string) (string, error) {
	return runSession(ctx, client.NewSession, cmd, maxCommandOutput)
}

// sshSession is the subset of *ssh.Session runCommand uses, so the
// ctx/limit handling can be tested without an SSH server.
type sshSession interface {
	Start(cmd string) error
	Wait() error
	Close() error
}

func runSession(ctx context.Context, open func() (*ssh.Session, error), cmd string, limit int) (string, error) {
	session, err := open()
	if err != nil {
		return "", fmt.Errorf("opening SSH session: %w", err)
	}
	out := &limitedBuffer{limit: limit}
	session.Stdout = out
	session.Stderr = out
	return waitSession(ctx, session, cmd, out)
}

func waitSession(ctx context.Context, session sshSession, cmd string, out *limitedBuffer) (string, error) {
	defer session.Close()
	if err := session.Start(cmd); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		out.mu.Lock()
		defer out.mu.Unlock()
		if out.exceeded {
			return "", fmt.Errorf("%w (%d bytes)", errOutputTooLarge, out.limit)
		}
		return out.buf.String(), err
	case <-ctx.Done():
		session.Close() // unblocks Wait; the goroutine drains into the buffered channel
		return "", ctx.Err()
	}
}

// parseDpkgList parses "status\tname\tversion\n" lines from dpkg-query,
// keeping only installed ("ii") packages. Malformed lines are skipped.
func parseDpkgList(raw string) map[string]string {
	pkgs := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		status, rest, ok := strings.Cut(sc.Text(), "\t")
		if !ok || strings.TrimSpace(status) != "ii" {
			continue
		}
		name, version, ok := strings.Cut(strings.TrimSpace(rest), "\t")
		if !ok || name == "" || version == "" {
			continue
		}
		pkgs[name] = strings.TrimSpace(version)
	}
	return pkgs
}

// parsePackageList parses "name\tversion\n" lines. Malformed lines are
// skipped, not fatal.
func parsePackageList(raw string) map[string]string {
	pkgs := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		name, version, ok := strings.Cut(line, "\t")
		if !ok || name == "" || version == "" {
			continue
		}
		pkgs[name] = version
	}
	return pkgs
}

// parseApkList parses `apk info -v` output, one package per line in
// "<name>-<version>-r<rel>" form (e.g. "openssl-3.1.4-r5",
// "py3-foo-1.2-r0"). A package name may itself contain dashes, but apk
// always appends a "-r<rel>" build suffix and the upstream version never
// contains a dash, so the last two dash-separated fields are always the
// version and release — everything before them is the name. Lines that
// don't fit that shape are skipped.
func parseApkList(raw string) map[string]string {
	pkgs := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		// apk info -v prints only the package token, but guard against any
		// trailing field by taking the first whitespace-delimited token.
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		line = strings.Fields(line)[0]
		parts := strings.Split(line, "-")
		if len(parts) < 3 {
			continue
		}
		name := strings.Join(parts[:len(parts)-2], "-")
		version := parts[len(parts)-2] + "-" + parts[len(parts)-1]
		if name == "" || version == "" {
			continue
		}
		pkgs[name] = version
	}
	return pkgs
}

// parsePacmanList parses `pacman -Q` output, one "<name> <version>" pair
// per line (e.g. "openssl 3.1.4-1"). Malformed lines are skipped.
func parsePacmanList(raw string) map[string]string {
	pkgs := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name, version := fields[0], fields[1]
		if name == "" || version == "" {
			continue
		}
		pkgs[name] = version
	}
	return pkgs
}
