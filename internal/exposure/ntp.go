package exposure

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/netutil"
)

// NTP control messages (mode 6, RFC 9327). Only opcode 2, read variables, of
// association 0 (the server itself) is sent.

const maxNTPFragments = 4

// NTPVariables is what a readvar disclosed.
type NTPVariables struct {
	Version string // the daemon's "version" variable, sanitized
	System  string
}

var (
	ntpVarRe     = regexp.MustCompile(`(\w+)=(?:"([^"]*)"|([^,\r\n]*))`)
	ntpdNumberRe = regexp.MustCompile(`\bntpd (\d+\.\d+\.\d+(?:p\d+)?)`)
)

// NtpdVersion is the ntpd release in the version variable, or "".
func (v NTPVariables) NtpdVersion() string {
	if m := ntpdNumberRe.FindStringSubmatch(v.Version); m != nil {
		return m[1]
	}
	return ""
}

// NTPReadvar asks for the server's variables. A nil result with a nil error
// means control queries are refused: either an error response, or silence
// from a server that still answers ordinary time requests.
func NTPReadvar(ctx context.Context, host string, port int) (*NTPVariables, error) {
	conn, err := discovery.DialUDP(ctx, net.JoinHostPort(host, strconv.Itoa(port)), udpWait)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	req := []byte{0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0} // version 2, mode 6, readvar
	_ = conn.SetDeadline(deadline(udpWait))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var data strings.Builder
	buf := make([]byte, 1500)
	for i := 0; i < maxNTPFragments; i++ {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if data.Len() > 0 {
				break
			}
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, ntpStillServes(ctx, host, port)
			}
			return nil, err
		}
		if n < 12 || buf[0]&0x07 != 6 || buf[1]&0x80 == 0 || buf[1]&0x1f != 2 {
			return nil, inconclusive("not an NTP control response")
		}
		if buf[1]&0x40 != 0 { // error bit
			return nil, nil
		}
		count := int(binary.BigEndian.Uint16(buf[10:]))
		data.Write(buf[12:min(n, 12+count)])
		if buf[1]&0x20 == 0 { // no more fragments
			break
		}
	}
	vars := &NTPVariables{}
	for _, m := range ntpVarRe.FindAllStringSubmatch(data.String(), -1) {
		value := netutil.SanitizeText(m[2]+m[3], 160)
		switch m[1] {
		case "version":
			vars.Version = value
		case "system":
			vars.System = value
		}
	}
	return vars, nil
}

// ntpStillServes tells silence that means "control queries disabled" from a
// server, or path, that stopped answering altogether.
func ntpStillServes(ctx context.Context, host string, port int) error {
	req := make([]byte, 48)
	req[0] = 0x1b // version 3, client
	if _, err := udpExchange(ctx, host, port, req); err != nil {
		return inconclusive("no reply to the control query or to a time request after it")
	}
	return nil
}

func deadline(d time.Duration) time.Time { return time.Now().Add(d) }
