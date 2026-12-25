package discovery

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

// errNoSTARTTLS: the server answered and will not upgrade the connection.
var errNoSTARTTLS = fmt.Errorf("%w: no STARTTLS offered", errTLSRefused)

var (
	// errSTARTTLSTemporary: the server turned the upgrade away for now. Not
	// a refusal, so it is retried and left as a coverage gap.
	errSTARTTLSTemporary = errors.New("temporarily refused STARTTLS")
	// errSTARTTLSReply: a reply with no end in sight.
	errSTARTTLSReply = errors.New("STARTTLS reply too long")
)

const (
	maxStartTLSLine  = 1024
	maxStartTLSLines = 64
)

// STARTTLSProtocol names the plaintext-to-TLS upgrade a port's service
// speaks ("smtp", "imap", "pop3" or "ftp"), or "" when it has none. The
// port number decides only when no service was identified.
func STARTTLSProtocol(service string, port int) string {
	switch strings.ToLower(service) {
	case "smtp", "submission":
		return "smtp"
	case "imap":
		return "imap"
	case "pop3":
		return "pop3"
	case "ftp":
		return "ftp"
	case "":
		switch port {
		case 25, 587:
			return "smtp"
		case 143:
			return "imap"
		case 110:
			return "pop3"
		case 21:
			return "ftp"
		}
	}
	return ""
}

// startTLSUpgrade reads the greeting and asks for TLS. It sends only the
// capability and upgrade commands: never a credential, sender or recipient.
func startTLSUpgrade(protocol string) func(net.Conn) error {
	return func(conn net.Conn) error {
		// The buffer is thrown away afterwards: a server says nothing
		// between its go-ahead and the ClientHello.
		r := bufio.NewReader(io.LimitReader(conn, maxStartTLSLine*maxStartTLSLines))
		// reply reads one, possibly multi-line, reply and returns its
		// last line.
		reply := func(final func(string) bool) (string, error) {
			for range maxStartTLSLines {
				line, err := netutil.ReadLineLimited(r, maxStartTLSLine)
				if err != nil {
					if errors.Is(err, io.EOF) {
						err = fmt.Errorf("%w: %w", errTLSClosed, err)
					}
					return "", err
				}
				line = strings.TrimRight(line, "\r\n")
				if final(line) {
					return line, nil
				}
			}
			return "", errSTARTTLSReply
		}
		// exchange sends command (none for the greeting) and wants a
		// reply that starts with ok.
		exchange := func(command, ok string, final func(string) bool) error {
			if command != "" {
				if _, err := io.WriteString(conn, command+"\r\n"); err != nil {
					return err
				}
			}
			line, err := reply(final)
			if err == nil && !strings.HasPrefix(line, ok) {
				err = errNoSTARTTLS
				if temporaryReply(protocol, command, line) {
					err = errSTARTTLSTemporary
				}
			}
			return err
		}
		// SMTP and FTP continue a reply with "250-", end it with "250 ".
		numbered := func(s string) bool { return replyCode(s) && (len(s) == 3 || s[3] == ' ') }
		tagged := func(s string) bool { return strings.HasPrefix(s, "a1 ") || imapBye(s) }
		anyLine := func(string) bool { return true }

		type step struct {
			command, ok string
			final       func(string) bool
		}
		var steps []step
		switch protocol {
		case "smtp":
			steps = []step{{"", "220", numbered}, {"EHLO groma.invalid", "250", numbered}, {"STARTTLS", "220", numbered}}
		case "ftp":
			steps = []step{{"", "220", numbered}, {"AUTH TLS", "234", numbered}}
		case "imap":
			steps = []step{{"", "* OK", anyLine}, {"a1 STARTTLS", "a1 OK", tagged}}
		case "pop3":
			steps = []step{{"", "+OK", anyLine}, {"STLS", "+OK", anyLine}}
		default:
			return errNoSTARTTLS
		}
		for _, s := range steps {
			if err := exchange(s.command, s.ok, s.final); err != nil {
				return err
			}
		}
		return nil
	}
}

// replyCode reports whether s opens with three digits.
func replyCode(s string) bool {
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	return len(s) >= 3 && digit(s[0]) && digit(s[1]) && digit(s[2])
}

func imapBye(line string) bool { return strings.HasPrefix(strings.ToUpper(line), "* BYE") }

// temporaryReply reports whether line, the unwanted answer to command ("" for
// the greeting), says "not now" rather than "no".
func temporaryReply(protocol, command, line string) bool {
	switch protocol {
	case "smtp", "ftp":
		return replyCode(line) && line[0] == '4'
	case "imap":
		return imapBye(line)
	case "pop3":
		up := strings.ToUpper(line)
		if !strings.HasPrefix(up, "-ERR") {
			return false
		}
		// An error instead of a greeting turns the client away; an error
		// to STLS means unsupported unless its code (RFC 2449, 3206) says
		// otherwise.
		if command == "" {
			return !strings.Contains(up, "[SYS/PERM]")
		}
		return strings.Contains(up, "[SYS/TEMP]") || strings.Contains(up, "[IN-USE]") || strings.Contains(up, "[LOGIN-DELAY]")
	}
	return false
}

// InspectSTARTTLS is InspectTLS for a service that starts in cleartext and
// upgrades on request. A server that offers no upgrade yields nothing.
func InspectSTARTTLS(ctx context.Context, host string, port int, protocol string, timeout time.Duration) ([]Weakness, error) {
	ws, err := inspectTLSWith(ctx, &tlsProber{ctx: ctx, host: host, timeout: timeout, start: startTLSUpgrade(protocol)}, port, true)
	for i := range ws {
		ws[i].Detail = "after " + strings.ToUpper(protocol) + " STARTTLS: " + ws[i].Detail
	}
	return ws, err
}
