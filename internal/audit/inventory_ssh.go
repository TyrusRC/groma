package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/netutil"
	"github.com/TyrusRC/groma/inventory"
)

// Host results. "skipped" means the host was never contacted.
const (
	HostOK          = "ok"
	HostUnreachable = "unreachable"
	HostKeyMismatch = "host_key_mismatch"
	HostAuthFailed  = "auth_failed"
	HostIncomplete  = "incomplete"
	HostSkipped     = "skipped"
)

const (
	maxInventoryHosts   = 1024
	maxAuthFailures     = 3
	maxOperatorFileSize = 4 << 20
)

// HostInventory is the result for one host.
type HostInventory struct {
	Address string `json:"address"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	// CollectedAt is when the visit ended, absent for a skipped host.
	CollectedAt time.Time `json:"collected_at,omitzero"`
	// HostKey is the key the host proved it holds, nil if it never got that far.
	HostKey   *HostKey   `json:"host_key,omitempty"`
	Inventory *Inventory `json:"inventory,omitempty"`
}

// HostKey identifies a host. Pinned is true when it matches known_hosts; a
// key that is not pinned is reported for comparison only.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Pinned      bool   `json:"pinned"`
}

// InventoryCollector logs in to hosts and collects their inventories.
type InventoryCollector struct {
	User  string
	Key   ssh.Signer
	Known *KnownHosts
	Port  int // default 22

	// Limits; zero means the default. Only tests change them.
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	scriptTimeout    time.Duration
	maxOutput        int
}

// Collect visits the hosts one after another, each at most once, and calls
// report after each. Sequential on purpose: with logins in flight, the key
// could be refused more often than the lockout guard allows.
func (c InventoryCollector) Collect(ctx context.Context, hosts []netip.Addr, report func(HostInventory)) {
	c.Port = orDefault(c.Port, 22)
	c.dialTimeout = orDefault(c.dialTimeout, 10*time.Second)
	c.handshakeTimeout = orDefault(c.handshakeTimeout, 30*time.Second)
	c.scriptTimeout = orDefault(c.scriptTimeout, 60*time.Second)
	c.maxOutput = orDefault(c.maxOutput, maxCommandOutput)

	seen := map[netip.Addr]bool{}
	refused := 0 // consecutive authentication failures
	for _, host := range hosts {
		host = host.Unmap()
		if seen[host] {
			continue
		}
		seen[host] = true
		res := HostInventory{Address: host.String()}
		switch {
		case ctx.Err() != nil:
			res.Status, res.Reason = HostSkipped, "the run was interrupted"
		case refused >= maxAuthFailures:
			res.Status, res.Reason = HostSkipped, fmt.Sprintf("not tried: the key was refused by %d hosts in a row", maxAuthFailures)
		default:
			if c.collectHost(ctx, host, &res) {
				refused = 0
			} else if res.Status == HostAuthFailed {
				refused++
			}
			res.CollectedAt = time.Now().UTC().Truncate(time.Second)
		}
		report(res)
	}
}

func orDefault[T int | time.Duration](v, def T) T {
	if v == 0 {
		return def
	}
	return v
}

// collectHost fills res and reports whether the login succeeded.
func (c InventoryCollector) collectHost(ctx context.Context, host netip.Addr, res *HostInventory) (loggedIn bool) {
	addr := netip.AddrPortFrom(host, uint16(c.Port))
	pins, err := c.Known.pins(addr)
	if err != nil {
		res.Status, res.Reason = HostKeyMismatch, err.Error()
		return false
	}

	conn, err := discovery.DialSession(ctx, addr.String(), c.dialTimeout)
	if err != nil {
		res.fail(ctx, HostUnreachable, "connecting", err)
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(c.handshakeTimeout))

	check := &hostKeyCheck{known: c.Known, addr: addr, pins: pins}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr.String(), &ssh.ClientConfig{
		User:              c.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(c.Key)},
		HostKeyCallback:   check.verify,
		HostKeyAlgorithms: hostKeyAlgorithms(pins),
	})
	key, keyErr := check.result()
	res.HostKey = key
	if err != nil {
		var neg *ssh.AlgorithmNegotiationError
		switch {
		case keyErr != nil:
			res.Status, res.Reason = HostKeyMismatch, keyErr.Error()
		case key != nil:
			// The host key is accepted, so authentication had begun. Any
			// failure from here counts for the lockout guard, a dropped or
			// stalled connection too: the host may have counted it.
			res.fail(ctx, HostAuthFailed, "logging in", err)
		case errors.As(err, &neg) && neg.What == "host key":
			res.Status, res.Reason = HostKeyMismatch, "the host offers no host key of a type pinned in known_hosts"
			if len(pins) == 0 {
				res.Reason = "the host is not in known_hosts and offers no supported host key type"
			}
		default:
			res.fail(ctx, HostUnreachable, "SSH handshake", err)
		}
		return false
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	out, runErr := c.runScript(conn, client)
	inv := parseInventory(out)
	if runErr != nil {
		inv.Complete = false
		inv.Problems = append([]string{netutil.SanitizeText(runErr.Error(), 0)}, inv.Problems...)
	}
	if ctx.Err() != nil {
		inv.Complete = false
		inv.Problems = append([]string{"the run was interrupted"}, inv.Problems...)
	}
	res.Inventory = inv
	res.Status = HostOK
	if !inv.Complete {
		res.Status, res.Reason = HostIncomplete, inv.Problems[0]
	}
	return true
}

// fail records an error. Its text may quote the peer, so it is sanitized.
func (r *HostInventory) fail(ctx context.Context, status, doing string, err error) {
	if ctx.Err() != nil {
		r.Status, r.Reason = HostIncomplete, "the run was interrupted while "+doing
		return
	}
	r.Status, r.Reason = status, netutil.SanitizeText(doing+": "+err.Error(), 0)
}

// runScript runs the fixed script in the connection's only session: no
// terminal, no forwarding, no environment, no input. It returns whatever
// arrived, with an error if that may not be all of it. Closing the connection
// is what ends a stalled or endless session, so no peer can hold it open.
func (c InventoryCollector) runScript(conn net.Conn, client *ssh.Client) (string, error) {
	_ = conn.SetDeadline(time.Time{})
	var timedOut atomic.Bool
	timer := time.AfterFunc(c.scriptTimeout, func() {
		timedOut.Store(true)
		conn.Close()
	})
	defer timer.Stop()
	timeoutErr := fmt.Errorf("the script did not finish within %s", c.scriptTimeout)

	session, err := client.NewSession()
	if err != nil {
		if timedOut.Load() {
			err = timeoutErr
		}
		return "", fmt.Errorf("opening an SSH session: %w", err)
	}
	defer session.Close()
	out := &cappedOutput{limit: c.maxOutput, full: func() { conn.Close() }}
	session.Stdout = out
	err = session.Run(inventory.Script)
	switch {
	case out.exceeded:
		err = fmt.Errorf("the output exceeded %d bytes", c.maxOutput)
	case err != nil && timedOut.Load():
		err = timeoutErr
	case err != nil:
		err = fmt.Errorf("running the script: %w", err)
	}
	return out.buf.String(), err
}

// cappedOutput keeps the first limit bytes and calls full once more arrive.
// session.Run returns only after its last Write, so it needs no lock.
type cappedOutput struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
	full     func()
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if room := w.limit - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:room])
		w.exceeded = true
		w.full()
		return room, errOutputTooLarge
	}
	return w.buf.Write(p)
}

// hostKeyCheck verifies the host key and remembers the first one seen. The
// library calls verify from its own goroutine, again on every key re-exchange.
type hostKeyCheck struct {
	known *KnownHosts
	addr  netip.AddrPort
	pins  []ssh.PublicKey

	mu  sync.Mutex
	key *HostKey
	err error
}

func (h *hostKeyCheck) verify(_ string, _ net.Addr, key ssh.PublicKey) error {
	err := h.known.check(h.addr, h.pins, key)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.key == nil {
		h.key = &HostKey{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Pinned: err == nil}
		h.err = err
	}
	return err
}

func (h *hostKeyCheck) result() (*HostKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.key, h.err
}

// secureHostKeyAlgorithms are the plain (non-certificate) algorithms accepted
// for host keys, in order of preference. SHA-1 signatures are left out.
var secureHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

// hostKeyAlgorithms asks the host for a key of a type that is pinned.
// Otherwise a host pinned by its RSA key may present its ed25519 key and be
// refused. With no pin any type will do: the key is only shown.
func hostKeyAlgorithms(pins []ssh.PublicKey) []string {
	if len(pins) == 0 {
		return slices.Clone(secureHostKeyAlgorithms)
	}
	var algos []string
	for _, algo := range secureHostKeyAlgorithms {
		format := algo
		if algo == ssh.KeyAlgoRSASHA512 || algo == ssh.KeyAlgoRSASHA256 {
			format = ssh.KeyAlgoRSA
		}
		if slices.ContainsFunc(pins, func(k ssh.PublicKey) bool { return k.Type() == format }) {
			algos = append(algos, algo)
		}
	}
	return algos
}

// KnownHosts is a known_hosts file used as a strict pin list.
type KnownHosts struct {
	callback ssh.HostKeyCallback
	caLines  map[int]bool // lines that pin a host CA, not a host key
	probe    ssh.PublicKey
}

// LoadKnownHosts reads an OpenSSH known_hosts file.
func LoadKnownHosts(path string) (*KnownHosts, error) {
	raw, _, err := readOperatorFile("known_hosts file", path)
	if err != nil {
		return nil, err
	}
	// knownhosts.New silently skips a line it cannot parse, which would
	// lose a mistyped @revoked. Refuse the whole file instead.
	n := 0
	for line := range bytes.Lines(raw) {
		n++
		if err := checkKnownHostsLine(line); err != nil {
			return nil, fmt.Errorf("known_hosts file %s line %d: %w", path, n, err)
		}
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("known_hosts file %s: %w", path, err)
	}
	k := &KnownHosts{callback: cb, caLines: map[int]bool{}}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for n := 1; sc.Scan(); n++ {
		if bytes.HasPrefix(bytes.TrimSpace(sc.Bytes()), []byte("@cert-authority")) {
			k.caLines[n] = true
		}
	}
	// The library only reveals the pinned keys when asked about another key.
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	if k.probe, err = ssh.NewPublicKey(pub); err != nil {
		return nil, err
	}
	return k, nil
}

// checkKnownHostsLine accepts a blank line, a comment or a valid entry.
func checkKnownHostsLine(line []byte) error {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == '#' {
		return nil
	}
	// ssh.ParseKnownHosts takes any marker, knownhosts only these two.
	if line[0] == '@' {
		if m := string(bytes.Fields(line)[0]); m != "@revoked" && m != "@cert-authority" {
			return errors.New("unknown marker")
		}
	}
	_, hosts, _, _, _, err := ssh.ParseKnownHosts(line)
	if err != nil || strings.HasPrefix(hosts[0], "@") {
		return errors.New("not a valid known_hosts entry")
	}
	return nil
}

// pins returns the host keys pinned for addr; none means the host is unknown.
// An error means it is listed, but only in ways that cannot be checked.
func (k *KnownHosts) pins(addr netip.AddrPort) ([]ssh.PublicKey, error) {
	err := k.callback(addr.String(), net.TCPAddrFromAddrPort(addr), k.probe)
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		return nil, fmt.Errorf("known_hosts lookup failed: %v", err)
	}
	var pins []ssh.PublicKey
	for _, w := range keyErr.Want {
		if !k.caLines[w.Line] {
			pins = append(pins, w.Key)
		}
	}
	if len(keyErr.Want) > 0 && len(pins) == 0 {
		return nil, errors.New("known_hosts pins this host only by a host CA, which is not supported; add its host key")
	}
	if len(pins) > 0 && len(hostKeyAlgorithms(pins)) == 0 {
		return nil, errors.New("known_hosts pins this host only by an unsupported key type; add its ed25519, ECDSA or RSA key")
	}
	return pins, nil
}

// check accepts key only if it is one of pins and not revoked.
func (k *KnownHosts) check(addr netip.AddrPort, pins []ssh.PublicKey, key ssh.PublicKey) error {
	if len(pins) == 0 {
		return errors.New("the host is not in known_hosts; refused before authentication")
	}
	pinned := slices.ContainsFunc(pins, func(p ssh.PublicKey) bool { return bytes.Equal(p.Marshal(), key.Marshal()) })
	if !pinned {
		return errors.New("the host key does not match known_hosts; refused before authentication")
	}
	if err := k.callback(addr.String(), net.TCPAddrFromAddrPort(addr), key); err != nil {
		return errors.New("the host key is revoked in known_hosts; refused before authentication")
	}
	return nil
}

// LoadInventoryKey reads the SSH private key. Errors never carry any of the
// file's content. On Windows, where mode bits say nothing about access, it
// returns a warning instead of checking them.
func LoadInventoryKey(path string) (key ssh.Signer, warning string, err error) {
	raw, info, err := readOperatorFile("key file", path)
	if err != nil {
		return nil, "", err
	}
	if runtime.GOOS == "windows" {
		warning = fmt.Sprintf("key file %s: file permissions cannot be verified on Windows; make sure only your account can read it", path)
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, "", fmt.Errorf("key file %s is accessible by group or others (mode %04o): run `chmod 600 %s`", path, perm, path)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) {
		return nil, "", fmt.Errorf("key file %s has a passphrase, which is not supported: use a dedicated key without one", path)
	}
	if err != nil {
		return nil, "", fmt.Errorf("key file %s is not a usable SSH private key", path)
	}
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		// Never fall back to a SHA-1 signature.
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, "", fmt.Errorf("key file %s: RSA key cannot sign with SHA-2", path)
		}
		if signer, err = ssh.NewSignerWithAlgorithms(as, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}); err != nil {
			return nil, "", fmt.Errorf("key file %s: RSA key cannot sign with SHA-2", path)
		}
	}
	return signer, warning, nil
}

// LoadInventoryHosts reads the approved hosts: one exact IP address per line,
// blank lines and # comments ignored. Names, ranges and ports are errors, so
// neither DNS nor a typo can widen the list.
func LoadInventoryHosts(path string) ([]netip.Addr, error) {
	raw, _, err := readOperatorFile("hosts file", path)
	if err != nil {
		return nil, err
	}
	var hosts []netip.Addr
	seen := map[netip.Addr]bool{}
	n := 0
	for line := range strings.Lines(string(raw)) {
		n++
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, err := netip.ParseAddr(line)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("hosts file %s line %d: want one exact IP address, without a name, range, port or zone", path, n)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, fmt.Errorf("hosts file %s line %d: %s is not a host address", path, n, addr)
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		hosts = append(hosts, addr)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("hosts file %s lists no address", path)
	}
	if len(hosts) > maxInventoryHosts {
		return nil, fmt.Errorf("hosts file %s lists %d hosts, more than %d: split it", path, len(hosts), maxInventoryHosts)
	}
	return hosts, nil
}

// readOperatorFile reads a regular file of bounded size and returns the mode
// of the file it read, not of whatever the path names a moment later.
func readOperatorFile(what, path string) ([]byte, os.FileInfo, error) {
	// Stat first: opening a named pipe would block.
	if info, err := os.Stat(path); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", what, err)
	} else if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s %s: not a regular file", what, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", what, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", what, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxOperatorFileSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", what, err)
	}
	if len(raw) > maxOperatorFileSize {
		return nil, nil, fmt.Errorf("%s %s: larger than %d bytes", what, path, maxOperatorFileSize)
	}
	return raw, info, nil
}
