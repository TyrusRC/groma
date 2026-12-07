package discovery

import (
	"context"
	"net"
	"regexp"
	"strings"
	"time"
)

// portProbe is an active, client-first probe for a service that never
// speaks first, so the NULL probe sees nothing. It is tried only on the
// service's well-known port: guided like nmap's per-port probe rarity, and
// so a request meant for Redis is never fired blindly at every open port.
type portProbe struct {
	payload []byte
	// identify returns the service for a reply, or nil if the reply is not
	// from the expected protocol.
	identify func(reply []byte) *ServiceInfo
}

var (
	redisVersionRe     = regexp.MustCompile(`redis_version:(\d[\w.]*)`)
	memcachedVersionRe = regexp.MustCompile(`^VERSION\s+(\d[\w.]*)`)
)

// portProbes are keyed by well-known port.
var portProbes = map[int]portProbe{
	// Redis: INFO works without auth on an open instance and reports the
	// exact version; an auth-protected one still answers with a RESP error,
	// which identifies the product though not the version.
	6379: {
		payload: []byte("INFO server\r\n"),
		identify: func(reply []byte) *ServiceInfo {
			cpe := []string{"cpe:/a:redis:redis"}
			if m := redisVersionRe.FindSubmatch(reply); m != nil {
				return &ServiceInfo{Product: "Redis", Version: string(m[1]), CPEs: cpe}
			}
			if len(reply) > 0 && (reply[0] == '-' || reply[0] == '$' || reply[0] == '+') &&
				(strings.Contains(string(reply), "NOAUTH") || strings.Contains(string(reply), "DENIED") ||
					strings.Contains(string(reply), "redis") || strings.Contains(string(reply), "ERR")) {
				return &ServiceInfo{Product: "Redis", CPEs: cpe}
			}
			return nil
		},
	},
	// memcached text protocol: "VERSION 1.6.9".
	11211: {
		payload: []byte("version\r\n"),
		identify: func(reply []byte) *ServiceInfo {
			if m := memcachedVersionRe.FindSubmatch(reply); m != nil {
				return &ServiceInfo{Product: "memcached", Version: string(m[1]), CPEs: []string{"cpe:/a:memcached:memcached"}}
			}
			return nil
		},
	},
	// PostgreSQL SSLRequest: the server answers a single 'S' or 'N' byte.
	// It reveals the product but not the version (the startup handshake
	// that carries it needs credentials).
	5432: {
		payload: []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f},
		identify: func(reply []byte) *ServiceInfo {
			if len(reply) == 1 && (reply[0] == 'S' || reply[0] == 'N') {
				return &ServiceInfo{Product: "PostgreSQL", CPEs: []string{"cpe:/a:postgresql:postgresql"}}
			}
			return nil
		},
	},
	// RDP: an X.224 Connection Request; a TPKT/X.224 Connection Confirm
	// (03 00 .. .. .. d0) comes back.
	3389: {
		payload: []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00},
		identify: func(reply []byte) *ServiceInfo {
			if len(reply) >= 6 && reply[0] == 0x03 && reply[1] == 0x00 && reply[5]&0xf0 == 0xd0 {
				return &ServiceInfo{Product: "rdp"}
			}
			return nil
		},
	},
}

// probeByPort runs the client-first probe registered for r.Port, if any.
func probeByPort(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	pp, ok := portProbes[r.Port]
	if !ok {
		return nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeBannerWait * 2))
	if _, err := conn.Write(pp.payload); err != nil {
		return nil
	}
	buf := make([]byte, 2048)
	n, _ := conn.Read(buf)
	if n == 0 {
		return nil
	}
	si := pp.identify(buf[:n])
	if si != nil && r.Banner == "" {
		r.Banner = trimBanner(firstLine(buf[:n]))
	}
	return si
}
