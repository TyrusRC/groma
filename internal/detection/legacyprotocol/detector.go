// Package legacyprotocol holds groma's SEED detection checks — a small,
// deliberately narrow starting set of well-established, zero-ambiguity
// network misconfigurations. groma's real detection-engine scope (what a
// mature network scanner checks beyond this) is intentionally deferred
// pending the operator's own OpenVAS/Tenable research — this package is not
// meant to grow ad hoc ahead of that; see README.md.
package legacyprotocol

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/netutil"
)

const (
	ftpDialTimeout = 3 * time.Second
	ftpTimeout     = 4 * time.Second
	// maxFTPReplyLines bounds one multi-line FTP reply and maxFTPLineBytes
	// one line of it; maxFTPReadBytes bounds the whole session's reads.
	maxFTPReplyLines = 64
	maxFTPLineBytes  = 1024
	maxFTPReadBytes  = 64 << 10
	// maxEvidenceRunes caps each server reply quoted in evidence.
	maxEvidenceRunes = 160
)

// Detect runs the seed checks against the ports a discovery scan found open,
// and returns any findings. Never returns an error for a check that simply
// found nothing — only for a context cancellation.
func Detect(ctx context.Context, host string, results []discovery.PortResult) []*core.Finding {
	var findings []*core.Finding
	for _, r := range results {
		if !r.Open {
			continue
		}
		switch {
		case r.Port == 23:
			findings = append(findings, telnetExposed(host, r))
		case isFTP(r):
			if f := ftpAnonymousLogin(ctx, host, r); f != nil {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// isFTP selects the ports the anonymous-login check runs on: the well-known
// port, plus any port whose greeting was recognised as FTP (an FTP server
// moved to 2121 is just as exposed).
func isFTP(r discovery.PortResult) bool {
	if r.Port == 21 {
		return true
	}
	if si := r.Fingerprint(); si != nil && si.Service == "ftp" {
		return true
	}
	return discovery.ServiceFromBanner(r.Banner) == "ftp"
}

// telnetExposed flags an open Telnet port — a cleartext remote-admin
// protocol with no transport encryption by design (not a scan artifact to
// confirm further; the exposure IS the finding). Severity reflects "a
// cleartext admin channel is reachable", not "credentials are known".
func telnetExposed(host string, r discovery.PortResult) *core.Finding {
	f := core.NewFinding("telnet_exposed", core.SeverityMedium)
	f.Tool = "groma"
	f.Title = "Telnet service exposed"
	f.Description = "Port 23 (Telnet) is open. Telnet transmits all traffic, " +
		"including credentials, in cleartext — anyone able to observe the " +
		"network path can recover them."
	f.Host, f.Port, f.Protocol, f.Service = host, r.Port, "tcp", "telnet"
	if r.Banner != "" {
		f.Evidence = "Service banner: " + r.Banner
	} else {
		f.Evidence = "TCP connect to port 23 succeeded."
	}
	f.CWE = []string{"CWE-319"} // Cleartext Transmission of Sensitive Information
	f.Remediation = "Disable Telnet; use SSH (port 22) for remote administration."
	return f
}

// ftpAnonymousLogin actively confirms whether the FTP server accepts the
// RFC 959 anonymous-login convention — a real, bounded, non-destructive
// control test (anonymous FTP is a deliberate guest-access mechanism; this
// checks whether it is lef on when it shouldn't be, the same class as Rule 6
// auth-control testing in Praetor's hunting rules, not unauthorized access
// to a real person's account).
func ftpAnonymousLogin(ctx context.Context, host string, r discovery.PortResult) *core.Finding {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", r.Port))
	conn, err := discovery.DialTCP(ctx, addr, ftpDialTimeout)
	if err != nil {
		return nil // port was open moments ago but isn't now — not a finding either way
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ftpTimeout))
	reader := bufio.NewReader(io.LimitReader(conn, maxFTPReadBytes))

	if code, _, err := readFTPReply(reader); err != nil || code != "220" {
		return nil // not a ready FTP server
	}
	if _, err := conn.Write([]byte("USER anonymous\r\n")); err != nil {
		return nil
	}
	userCode, userResp, err := readFTPReply(reader)
	if err != nil {
		return nil
	}
	passCode, passResp := userCode, userResp
	// 230 straight after USER is a server that needs no password at all.
	if userCode != "230" {
		if userCode != "331" && userCode != "332" {
			return nil
		}
		if _, err := conn.Write([]byte("PASS anonymous@example.com\r\n")); err != nil {
			return nil
		}
		if passCode, passResp, err = readFTPReply(reader); err != nil {
			return nil
		}
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))

	// 230 = login successful. 331 on USER is normal (asking for a password);
	// the real signal is PASS returning 230 rather than 530 (not logged in).
	if passCode != "230" {
		return nil
	}
	f := core.NewFinding("ftp_anonymous_login", core.SeverityLow)
	f.Tool = "groma"
	f.Title = "FTP anonymous login accepted"
	f.Description = "The FTP server accepts the anonymous/guest login convention."
	f.Host, f.Port, f.Protocol, f.Service = host, r.Port, "tcp", "ftp"
	f.Evidence = fmt.Sprintf("USER anonymous -> %s | PASS ... -> %s",
		netutil.SanitizeText(userResp, maxEvidenceRunes), netutil.SanitizeText(passResp, maxEvidenceRunes))
	f.CWE = []string{"CWE-287"} // Improper Authentication
	f.Remediation = "Disable anonymous FTP unless intentionally serving public files; " +
		"if intentional, confirm the anonymous account cannot write or escape its chroot."
	return f
}

var errFTPReply = errors.New("ftp: malformed or overlong reply")

// readFTPReply reads one complete FTP reply (RFC 959 §4.2) and returns its
// three-digit code and final line. A multi-line reply opens with "NNN-" and
// ends at the first line that starts with the same code and a space;
// reading only the first line would leave the rest queued, so every later
// reply would be read one step behind.
func readFTPReply(r *bufio.Reader) (code, last string, err error) {
	first, err := netutil.ReadLineLimited(r, maxFTPLineBytes)
	if err != nil {
		return "", "", err
	}
	first = strings.TrimRight(first, "\r\n")
	if !isReplyCode(first) {
		return "", "", errFTPReply
	}
	code = first[:3]
	if len(first) == 3 || first[3] != '-' {
		return code, first, nil
	}
	for i := 0; i < maxFTPReplyLines; i++ {
		line, err := netutil.ReadLineLimited(r, maxFTPLineBytes)
		if err != nil {
			return "", "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, code) && (len(line) == 3 || line[3] == ' ') {
			return code, line, nil
		}
	}
	return "", "", errFTPReply
}

func isReplyCode(line string) bool {
	if len(line) < 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if line[i] < '0' || line[i] > '9' {
			return false
		}
	}
	return len(line) == 3 || line[3] == ' ' || line[3] == '-'
}
