//go:build linux

package discovery

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// ErrSYNUnavailable means a raw-socket SYN scan cannot run here: not root /
// no CAP_NET_RAW, a non-IPv4 target, or a non-Linux build. Callers fall
// back to the connect scanner.
var ErrSYNUnavailable = errors.New("SYN scan unavailable")

// synSettle is the shortest time to keep listening after a round's last
// probe for slow replies (see synSettleFor).
const synSettle = 1500 * time.Millisecond

// synSettleFor sizes a round's reply wait from the measured RTT, like the
// connect scanner's DialTimeoutForRTT: 4xRTT plus a margin, at least
// synSettle, at most maxDialTimeout. A retry round waits twice as long
// (capped at maxReprobeTimeout): its probes are the ones a slow or
// rate-limiting path already dropped once.
func synSettleFor(rtt time.Duration, retry bool) time.Duration {
	d := synSettle
	if rtt > 0 {
		d = clampDuration(rttTimeoutMultiplier*rtt+rttTimeoutMargin, synSettle, maxDialTimeout)
	}
	if retry {
		d = min(2*d, maxReprobeTimeout)
	}
	return d
}

// defaultSYNRate caps SYN probes per second, across every host, when no
// --rate is set: a raw sender is otherwise limited only by the NIC, and an
// unpaced burst overruns the local send queue, upstream buffers and the
// target's SYN-flood defences alike.
const defaultSYNRate = 20000

var defaultSYNLimiter = NewRateLimiter(defaultSYNRate)

// Transient-send backoff: ENOBUFS/EAGAIN mean the local queue is full, not
// that the scan is broken, so wait for it to drain instead of aborting.
const (
	sendBackoffInitial = time.Millisecond
	sendBackoffMax     = 200 * time.Millisecond
	sendMaxRetries     = 8
)

// synRecvBuffer is the shared receive socket's buffer request.
const synRecvBuffer = 8 << 20

// ScanSYN is a half-open scan: it sends a SYN to each port and
// classifies the reply (SYN+ACK open, RST closed, silence filtered) without
// completing a handshake, which is faster and lighter than connect()
// because no socket or file descriptor is held per port. Open ports are
// then confirmed and banner-grabbed with a normal connect, so fingerprinting
// and the "every open port is a real handshake" guarantee are unchanged.
//
// Replies are validated against a per-scan secret cookie in the sequence
// number, so unrelated or spoofed packets cannot add ports. Unanswered ports
// are re-probed Retries times (the same lost-packet handling as connect).
// All concurrent scans share one raw send and one raw receive socket; the
// receiver routes each reply by its source address and our source port.
// Each open port's first SYN+ACK is kept in PortResult.Stack for GuessOS.
//
// IPv4 only: an IPv6 target (literal, or a name with no A record) returns
// ErrSYNUnavailable and the caller falls back to the connect scanner, which
// handles IPv6 fully.
func (s *Scanner) ScanSYN(ctx context.Context, host string, ports []int) ([]PortResult, error) {
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	dst, err := resolveIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	src, err := localAddrFor(dst)
	if err != nil {
		return nil, fmt.Errorf("%w: no route: %v", ErrSYNTargetUnsupported, err)
	}

	eng, err := acquireSYNEngine()
	if err != nil {
		return nil, err
	}
	defer releaseSYNEngine()

	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}

	results := make([]PortResult, len(ports))
	index := make(map[uint16]int, len(ports))
	for i, p := range ports {
		results[i].Port = p
		index[uint16(p)] = i
	}

	var mu sync.Mutex
	answered := make([]bool, len(ports)) // open or closed
	handle := func(r synReply) {
		i, ok := index[r.srcPort]
		if !ok || r.ack != synCookie(secret, dst, r.srcPort)+1 {
			return // not a reply to one of our probes
		}
		mu.Lock()
		answered[i] = true
		results[i].Checked = true
		results[i].Open = r.open
		results[i].Filtered = false
		if r.open && results[i].Stack == nil {
			st := r.stack
			results[i].Stack = &st
		}
		mu.Unlock()
	}
	srcPort, err := eng.register(dst, handle)
	if err != nil {
		return nil, err
	}
	defer eng.demux.unregister(dst, srcPort)

	limiter := s.Limiter
	if limiter == nil {
		limiter = defaultSYNLimiter
	}
	to := syscall.SockaddrInet4{Addr: dst.As4()}
	send := func(i int) error {
		seg := buildSYN(src, dst, srcPort, uint16(ports[i]), synCookie(secret, dst, uint16(ports[i])))
		return sendWithBackoff(ctx, func() error { return syscall.Sendto(eng.sendFD, seg, 0, &to) })
	}

	sent := make([]bool, len(ports)) // at least one probe left the host
	attempts := make([]int, len(ports))
	answeredIn := make([]int, len(ports)) // round of the first answer
	order := priorityOrder(ports)
	var sendErr error
	for round := 0; round <= s.Retries && sendErr == nil; round++ {
		mu.Lock()
		var pending []int
		for _, i := range order {
			if !answered[i] && (round <= 1 || isCommonPort(ports[i])) {
				pending = append(pending, i)
			}
		}
		mu.Unlock()
		if len(pending) == 0 {
			break
		}
		for _, i := range pending {
			if err := limiter.WaitHost(ctx, host); err != nil {
				sendErr = err
				break
			}
			err := send(i)
			if errors.Is(err, errSendCongested) {
				limiter.Observe(host, OutcomeLocalPressure)
				continue // queue stayed full: leave it for the next round
			}
			if err != nil {
				sendErr = err
				break
			}
			sent[i] = true
			attempts[i]++
		}
		// Let replies to this round arrive before deciding what to retry.
		select {
		case <-time.After(synSettleFor(s.RTT, round > 0)):
		case <-ctx.Done():
			sendErr = ctx.Err()
		}
		if sendErr == nil {
			observeSYNRound(limiter, host, pending, sent, answered, results, round > 0, &mu)
		}
		mu.Lock()
		for _, i := range pending {
			if answered[i] && answeredIn[i] == 0 {
				answeredIn[i] = round + 1
			}
		}
		mu.Unlock()
	}
	// Stop routing replies before reading the results.
	eng.demux.unregister(dst, srcPort)

	if sendErr != nil && sendErr != ctx.Err() {
		return results, fmt.Errorf("SYN send failed: %w", sendErr)
	}
	// Silence after every round: filtered/dropped. A context that ended first,
	// or a port no probe ever reached the wire for, stays unknown, never
	// "closed" or "filtered".
	for i := range results {
		if !answered[i] {
			results[i].Checked = ctx.Err() == nil && sendErr == nil && sent[i]
			results[i].Filtered = results[i].Checked
		}
		// Attempts and Recovered mean what they do for the connect scan:
		// probes sent, and an open answer only a re-probe drew out.
		results[i].Attempts = attempts[i]
		results[i].Recovered = results[i].Open && answeredIn[i] > 1
	}

	s.confirmOpen(ctx, host, results)
	s.recheckRefused(ctx, host, order, results)

	unchecked := 0
	for _, r := range results {
		if !r.Checked {
			unchecked++
		}
	}
	if unchecked > 0 {
		return results, fmt.Errorf("scan incomplete: %d of %d port(s) were never probed before the context ended or the send queue stayed full, or answered but could not be confirmed by a handshake (status unknown, not confirmed closed)", unchecked, len(results))
	}
	return results, nil
}

// observeSYNRound reports one round's outcomes to an adaptive limiter, in
// bulk once the round has settled: answers arrive asynchronously while
// silence is only known at the end, so feeding them as they come would make
// every round look like a sudden burst of timeouts. In a retry round an
// answer is proven loss on an earlier probe.
func observeSYNRound(limiter *RateLimiter, host string, pending []int, sent, answered []bool, results []PortResult, retry bool, mu *sync.Mutex) {
	if !limiter.Adaptive() {
		return
	}
	mu.Lock()
	outcomes := make([]Outcome, 0, len(pending))
	for _, i := range pending {
		switch {
		case !sent[i]:
			continue
		case !answered[i]:
			outcomes = append(outcomes, OutcomeTimeout)
		case retry:
			outcomes = append(outcomes, OutcomeRecovered)
		case results[i].Open:
			outcomes = append(outcomes, OutcomeAnswered)
		default:
			outcomes = append(outcomes, OutcomeReset)
		}
	}
	mu.Unlock()
	for _, o := range outcomes {
		limiter.Observe(host, o)
	}
}

// errSendCongested means the local send queue stayed full through every
// backoff retry.
var errSendCongested = errors.New("raw send queue full")

// isTransientSendErr reports a send failure that clears once the local
// queue drains.
func isTransientSendErr(err error) bool {
	return errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR)
}

// sendWithBackoff runs send, retrying transient failures with exponential
// backoff. A persistent transient failure yields errSendCongested; any
// other error (or ctx ending) is returned as is.
func sendWithBackoff(ctx context.Context, send func() error) error {
	backoff := sendBackoffInitial
	for attempt := 0; ; attempt++ {
		err := send()
		if err == nil || !isTransientSendErr(err) {
			return err
		}
		if attempt == sendMaxRetries {
			return fmt.Errorf("%w: %v", errSendCongested, err)
		}
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
		backoff = min(backoff*2, sendBackoffMax)
	}
}

// synEngine is the raw send socket and the single raw receive socket that
// every concurrent SYN scan shares, plus the goroutine that reads replies
// and routes them through demux.
type synEngine struct {
	sendFD, recvFD int
	demux          *synDemux
	stop           chan struct{}
	done           chan struct{}
}

var (
	synEngineMu   sync.Mutex
	synEngineCur  *synEngine
	synEngineRefs int
)

// acquireSYNEngine returns the shared engine, opening it on first use.
// Every successful call must be paired with releaseSYNEngine.
func acquireSYNEngine() (*synEngine, error) {
	synEngineMu.Lock()
	defer synEngineMu.Unlock()
	if synEngineCur == nil {
		eng, err := openSYNEngine()
		if err != nil {
			return nil, err
		}
		synEngineCur = eng
	}
	synEngineRefs++
	return synEngineCur, nil
}

// releaseSYNEngine drops a reference and closes the sockets with the last.
func releaseSYNEngine() {
	synEngineMu.Lock()
	defer synEngineMu.Unlock()
	synEngineRefs--
	if synEngineRefs > 0 || synEngineCur == nil {
		return
	}
	eng := synEngineCur
	synEngineCur = nil
	close(eng.stop)
	<-eng.done
	syscall.Close(eng.sendFD)
	syscall.Close(eng.recvFD)
}

func openSYNEngine() (*synEngine, error) {
	sendFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("%w: raw socket: %v (needs root or CAP_NET_RAW)", ErrSYNUnavailable, err)
	}
	recvFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		syscall.Close(sendFD)
		return nil, fmt.Errorf("%w: raw socket: %v", ErrSYNUnavailable, err)
	}
	_ = syscall.SetsockoptInt(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, synRecvBuffer)
	tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	eng := &synEngine{
		sendFD: sendFD,
		recvFD: recvFD,
		demux:  newSYNDemux(),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go eng.receive()
	return eng, nil
}

func (e *synEngine) receive() {
	defer close(e.done)
	buf := make([]byte, 2048)
	for {
		select {
		case <-e.stop:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(e.recvFD, buf, 0)
		if err != nil || n <= 0 {
			continue // timeout or transient: re-check stop
		}
		e.demux.dispatch(buf[:n])
	}
}

// register claims a source port for a scan of dst: random, outside the
// kernel's ephemeral range, and not in use by a concurrent scan of the same
// host.
func (e *synEngine) register(dst netip.Addr, handle func(synReply)) (uint16, error) {
	lo, hi := ephemeralPortRange()
	for attempt := 0; attempt < 32; attempt++ {
		var raw [2]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		p := pickSourcePort(lo, hi, binary.BigEndian.Uint16(raw[:]))
		if e.demux.register(dst, p, handle) {
			return p, nil
		}
	}
	return 0, fmt.Errorf("SYN scan: no free source port for %s", dst)
}

// confirmOpen re-dials every SYN-open port with a full handshake to grab its
// banner. If the handshake fails (a tarpit or a SYN-ACK-everything firewall)
// the port is demoted to filtered rather than reported open on a half-open
// reply alone. One whose handshake never ran because ctx ended is unknown.
func (s *Scanner) confirmOpen(ctx context.Context, host string, results []PortResult) {
	sem := s.Gate
	if sem == nil {
		sem = make(chan struct{}, max(1, s.Concurrency))
	}
	var wg sync.WaitGroup
	confirmed := make([]bool, len(results))
	defer func() {
		wg.Wait()
		for i := range results {
			if results[i].Open && !confirmed[i] {
				results[i] = PortResult{Port: results[i].Port, Attempts: results[i].Attempts}
			}
		}
	}()
	for i := range results {
		if !results[i].Open {
			continue
		}
		// Confirmation dials are new connections too: pace them like the
		// connect scanner does, and never block on a full gate after ctx
		// has ended.
		if err := s.Limiter.WaitHost(ctx, host); err != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			var r PortResult
			relapsed := false
			for attempt := 0; attempt <= s.Retries; attempt++ {
				r = s.scanOnce(ctx, host, results[i].Port, s.DialTimeout)
				if r.Open {
					break
				}
				relapsed = attempt > 0 // one failure can be ordinary loss
			}
			if r.Open {
				r.Stack = results[i].Stack // the confirming connect cannot see the SYN+ACK
				r.Attempts, r.Recovered = results[i].Attempts, results[i].Recovered
				r.Rechecked, r.Relapsed = true, relapsed
				results[i], confirmed[i] = r, true
				return
			}
			if ctx.Err() == nil {
				results[i] = PortResult{Port: results[i].Port, Checked: true, Filtered: true, Attempts: results[i].Attempts, Relapsed: true}
			}
		}(i)
	}
}

// recheckRefused re-dials a few refused ports of a mostly silent host with no
// open port, whose steady filtering confirmOpen had nothing to confirm with.
func (s *Scanner) recheckRefused(ctx context.Context, host string, order []int, results []PortResult) {
	if !SummarizeSweep(results).DropsByDefault() {
		return
	}
	for _, i := range answeringPorts(order, results) {
		if !results[i].Open {
			s.recheckAnswering(ctx, host, &results[i], s.Gate, s.DialTimeout)
		}
	}
}

// resolveIPv4 returns host's IPv4 scan address: the pinned one when ctx
// pins host (see WithPin), else a literal or a fresh lookup. An IPv4-mapped
// IPv6 answer (/etc/hosts can give ::ffff:a.b.c.d) is unmapped: the replies
// come from the plain IPv4 address and would never match it otherwise.
func resolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	if pin, ok := PinFrom(ctx); ok && sameHostName(host, pin.Name) {
		if !pin.V4.IsValid() {
			return netip.Addr{}, fmt.Errorf("%w: %s: %v", ErrSYNTargetUnsupported, host, errNoIPv4Pin)
		}
		return pin.V4, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if !a.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: %s is not an IPv4 address", ErrSYNTargetUnsupported, host)
		}
		return a, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: cannot resolve %s to IPv4", ErrSYNTargetUnsupported, host)
	}
	for _, a := range ips {
		if a = a.Unmap(); a.Is4() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: cannot resolve %s to IPv4", ErrSYNTargetUnsupported, host)
}

// localAddrFor returns the source address the kernel would use to reach dst
// (a UDP "connect" sends nothing; it only selects the route).
func localAddrFor(dst netip.Addr) (netip.Addr, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	a, ok := netip.AddrFromSlice(c.LocalAddr().(*net.UDPAddr).IP.To4())
	if !ok {
		return netip.Addr{}, errors.New("no IPv4 source address")
	}
	return a, nil
}

// RawSocketsAvailable reports whether this process may open the raw sockets
// the SYN scanner needs (root or CAP_NET_RAW). It opens and closes one raw
// socket and sends nothing.
func RawSocketsAvailable() bool {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false
	}
	syscall.Close(fd)
	return true
}
