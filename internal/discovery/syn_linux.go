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

// synSettle is how long to keep listening after the last probe for slow
// replies.
const synSettle = 1500 * time.Millisecond

// ScanSYN is a half-open scan: it sends a bare SYN to each port and
// classifies the reply (SYN+ACK open, RST closed, silence filtered) without
// completing a handshake, which is faster and lighter than connect()
// because no socket or file descriptor is held per port. Open ports are
// then confirmed and banner-grabbed with a normal connect, so fingerprinting
// and the "every open port is a real handshake" guarantee are unchanged.
//
// Replies are validated against a per-scan secret cookie in the sequence
// number, so unrelated or spoofed packets cannot add ports. Unanswered ports
// are re-probed Retries times (the same lost-packet handling as connect).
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
		return nil, fmt.Errorf("%w: no route: %v", ErrSYNUnavailable, err)
	}

	sendFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("%w: raw socket: %v (needs root or CAP_NET_RAW)", ErrSYNUnavailable, err)
	}
	defer syscall.Close(sendFD)
	recvFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("%w: raw socket: %v", ErrSYNUnavailable, err)
	}
	defer syscall.Close(recvFD)
	_ = syscall.SetsockoptInt(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)

	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	var srcPortRaw [2]byte
	if _, err := rand.Read(srcPortRaw[:]); err != nil {
		return nil, err
	}
	srcPort := 40000 + binary.BigEndian.Uint16(srcPortRaw[:])%20000

	results := make([]PortResult, len(ports))
	index := make(map[uint16]int, len(ports))
	for i, p := range ports {
		results[i].Port = p
		index[uint16(p)] = i
	}

	var mu sync.Mutex
	answered := make([]bool, len(ports)) // open or closed
	stop := make(chan struct{})
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		buf := make([]byte, 2048)
		tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
		_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(recvFD, buf, 0)
			if err != nil || n <= 0 {
				continue // timeout or transient: re-check stop
			}
			r, ok := parseIPv4TCP(buf[:n])
			if !ok || r.srcIP != dst || r.dstPort != srcPort {
				continue
			}
			i, ok := index[r.srcPort]
			if !ok || (!r.open && !r.closed) {
				continue
			}
			if r.ack != synCookie(secret, dst, r.srcPort)+1 {
				continue // not a reply to one of our probes
			}
			mu.Lock()
			answered[i] = true
			results[i].Checked = true
			results[i].Open = r.open
			results[i].Filtered = false
			mu.Unlock()
		}
	}()

	to := syscall.SockaddrInet4{Addr: dst.As4()}
	send := func(i int) error {
		seg := buildSYN(src, dst, srcPort, uint16(ports[i]), synCookie(secret, dst, uint16(ports[i])))
		return syscall.Sendto(sendFD, seg, 0, &to)
	}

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
			if err := s.Limiter.Wait(ctx); err != nil {
				sendErr = err
				break
			}
			if err := send(i); err != nil {
				sendErr = err
				break
			}
		}
		// Let replies to this round arrive before deciding what to retry.
		select {
		case <-time.After(synSettle):
		case <-ctx.Done():
			sendErr = ctx.Err()
		}
	}
	close(stop)
	<-recvDone

	if sendErr != nil && sendErr != ctx.Err() {
		return results, fmt.Errorf("SYN send failed: %w", sendErr)
	}
	// Silence after every round: filtered/dropped. A context that ended first
	// leaves the unanswered ports unknown, never "closed".
	mu.Lock()
	for i := range results {
		if !answered[i] {
			results[i].Checked = ctx.Err() == nil && sendErr == nil
			results[i].Filtered = results[i].Checked
		}
	}
	mu.Unlock()

	s.confirmOpen(ctx, host, results)

	unchecked := 0
	for _, r := range results {
		if !r.Checked {
			unchecked++
		}
	}
	if unchecked > 0 {
		return results, fmt.Errorf("scan incomplete: %d of %d port(s) were never reached before the context ended (status unknown, not confirmed closed)", unchecked, len(results))
	}
	return results, nil
}

// confirmOpen re-dials every SYN-open port with a full handshake to grab its
// banner. If the handshake fails (a tarpit or a SYN-ACK-everything firewall)
// the port is demoted to filtered rather than reported open on a half-open
// reply alone.
func (s *Scanner) confirmOpen(ctx context.Context, host string, results []PortResult) {
	sem := s.Gate
	if sem == nil {
		sem = make(chan struct{}, max(1, s.Concurrency))
	}
	var wg sync.WaitGroup
	for i := range results {
		if !results[i].Open {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			var r PortResult
			for attempt := 0; attempt <= s.Retries; attempt++ {
				r = s.scanOnce(ctx, host, results[i].Port)
				if r.Open {
					break
				}
			}
			if r.Open {
				results[i] = r
				return
			}
			if ctx.Err() == nil {
				results[i] = PortResult{Port: results[i].Port, Checked: true, Filtered: true}
			}
		}(i)
	}
	wg.Wait()
}

func resolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: %s is not an IPv4 address", ErrSYNUnavailable, host)
		}
		return a, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: cannot resolve %s to IPv4", ErrSYNUnavailable, host)
	}
	return ips[0], nil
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
