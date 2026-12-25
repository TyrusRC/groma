package discovery

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"time"
)

// portProbe is an active, client-first probe for a service that never
// speaks first, so the NULL probe sees nothing. It runs first on the
// service's well-known port (guided like nmap's per-port probe rarity);
// on any other port it is tried only after the NULL, HTTP and TLS probes
// all failed to identify a silent port (see probeClientFirstAnyPort).
type portProbe struct {
	port int // well-known port
	// portOnly keeps the probe off other ports, so that each added protocol
	// does not add a connection to every unidentified silent port.
	portOnly bool
	payload  []byte
	// identify returns the service for a reply, or nil if the reply is not
	// from the expected protocol.
	identify func(reply []byte) *ServiceInfo
}

var (
	redisForkRe        = regexp.MustCompile(`(?m)^(?:server_name:(\w+)|(valkey|dragonfly|keydb|garnet)_version:)`)
	valkeyVersionRe    = regexp.MustCompile(`(?m)^valkey_version:(\d[\w.]*)`)
	redisVersionRe     = regexp.MustCompile(`redis_version:(\d[\w.]*)`)
	memcachedVersionRe = regexp.MustCompile(`^VERSION\s+(\d[\w.]*)`)
)

// portProbes are ordered by how often the service turns up on a
// non-default port in practice, which is the order probeClientFirstAnyPort
// tries them in.
var portProbes = []portProbe{
	// Redis: INFO works without auth on an open instance and reports the
	// exact version; an auth-protected one still answers with a RESP error,
	// which identifies the product though not the version.
	{
		port:    6379,
		payload: []byte("INFO server\r\n"),
		identify: func(reply []byte) *ServiceInfo {
			if si := redisFork(reply); si != nil {
				return si
			}
			cpe := []string{"cpe:/a:redis:redis"}
			if m := redisVersionRe.FindSubmatch(reply); m != nil {
				// INFO answered: the instance runs commands without AUTH.
				return &ServiceInfo{Product: "Redis", Version: string(m[1]), CPEs: cpe, Service: "redis", NoAuth: true}
			}
			if len(reply) > 0 && (reply[0] == '-' || reply[0] == '$' || reply[0] == '+') &&
				(strings.Contains(string(reply), "NOAUTH") || strings.Contains(string(reply), "DENIED") ||
					strings.Contains(string(reply), "redis") || strings.Contains(string(reply), "ERR")) {
				return &ServiceInfo{Product: "Redis", CPEs: cpe, Service: "redis"}
			}
			return nil
		},
	},
	// memcached text protocol: "VERSION 1.6.9".
	{
		port:    11211,
		payload: []byte("version\r\n"),
		identify: func(reply []byte) *ServiceInfo {
			if m := memcachedVersionRe.FindSubmatch(reply); m != nil {
				return &ServiceInfo{Product: "memcached", Version: string(m[1]), CPEs: []string{"cpe:/a:memcached:memcached"}, Service: "memcached"}
			}
			return nil
		},
	},
	// PostgreSQL SSLRequest: the server answers a single 'S' or 'N' byte.
	// It reveals the product but not the version (the startup handshake
	// that carries it needs credentials).
	{
		port:    5432,
		payload: []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f},
		identify: func(reply []byte) *ServiceInfo {
			if len(reply) == 1 && (reply[0] == 'S' || reply[0] == 'N') {
				return &ServiceInfo{Product: "PostgreSQL", CPEs: []string{"cpe:/a:postgresql:postgresql"}, Service: "postgres"}
			}
			return nil
		},
	},
	// RDP: an X.224 Connection Request; a TPKT/X.224 Connection Confirm
	// (03 00 .. .. .. d0) comes back.
	{
		port:    3389,
		payload: []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00},
		identify: func(reply []byte) *ServiceInfo {
			if len(reply) >= 6 && reply[0] == 0x03 && reply[1] == 0x00 && reply[5]&0xf0 == 0xd0 {
				return &ServiceInfo{Product: "rdp", Service: "rdp"}
			}
			return nil
		},
	},
	// MongoDB: OP_MSG {buildinfo: 1, $db: "admin"}. buildinfo is one of the
	// few commands a server answers before authentication, with its version.
	{
		port:     27017,
		payload:  mongoBuildInfoMsg(),
		identify: identifyMongo,
	},
	// AMQP 0-9-1: the protocol header. A broker answers Connection.Start,
	// whose server-properties table names the product and version.
	{
		port:     5672,
		payload:  []byte("AMQP\x00\x00\x09\x01"),
		identify: identifyAMQP,
	},
	// ZooKeeper four-letter word "srvr" (the one 3.5+ whitelists by default).
	{
		port:     2181,
		payload:  []byte("srvr"),
		identify: identifyZooKeeper,
	},
	// SQL Server TDS PRELOGIN: sent before any login, answered with the
	// server version.
	{port: 1433, portOnly: true, payload: mssqlPrelogin, identify: identifyMSSQL},
	// LDAP anonymous search of the root DSE (RFC 4512 section 5.1).
	{port: 389, portOnly: true, payload: ldapRootDSEQuery(), identify: identifyLDAP},
	// Cassandra native protocol OPTIONS.
	{port: 9042, portOnly: true, payload: []byte{0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00}, identify: identifyCassandra},
	// MQTT 3.1.1 CONNECT with a clean session and no credentials.
	{port: 1883, portOnly: true, payload: MQTTConnectPacket("groma-probe"), identify: identifyMQTT},
	// AJP13 CPing.
	{port: 8009, portOnly: true, payload: []byte{0x12, 0x34, 0x00, 0x01, 0x0a}, identify: identifyAJP},
	// Java RMI (JRMP) stream protocol header.
	{port: 1099, portOnly: true, payload: []byte("JRMI\x00\x02\x4b"), identify: identifyRMI},
	// Kafka ApiVersions v0.
	{port: 9092, portOnly: true, payload: kafkaAPIVersions, identify: identifyKafka},
	// PPTP Start-Control-Connection-Request (RFC 2637 section 2.1).
	{port: 1723, portOnly: true, payload: pptpStartRequest(), identify: identifyPPTP},
}

// redisFork identifies a Redis-compatible server from its INFO reply, or
// returns nil for Redis itself. A fork keeps redis_version at a frozen
// compatibility value (Valkey: 7.2.4), which says nothing about its fixes.
func redisFork(info []byte) *ServiceInfo {
	m := redisForkRe.FindSubmatch(info)
	if m == nil || redisVersionRe.Find(info) == nil {
		return nil
	}
	name := strings.ToLower(string(m[1]) + string(m[2]))
	si := &ServiceInfo{Product: name, Service: "redis", NoAuth: true}
	switch name {
	case "redis":
		return nil
	case "valkey":
		si.Product, si.CPEs = "Valkey", []string{"cpe:/a:lfprojects:valkey"}
		if v := valkeyVersionRe.FindSubmatch(info); v != nil {
			si.Version = string(v[1])
		}
	}
	return si
}

// clientFirstAnyPortWait bounds each speculative client-first probe on a
// non-default port. Shorter than the well-known-port wait because every
// such probe costs a connection to a port that most likely is none of
// these services.
const clientFirstAnyPortWait = 1500 * time.Millisecond

// maxClientFirstReply caps what is read back from a client-first probe.
const maxClientFirstReply = 2048

// probeByPort runs the client-first probe registered for r.Port, if any.
func probeByPort(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	for _, pp := range portProbes {
		if pp.port == r.Port {
			return runPortProbe(ctx, addr, pp, probeBannerWait*2)
		}
	}
	return nil
}

// probeClientFirstAnyPort tries every client-first probe not registered
// for r.Port (that one already ran in probeByPort), in likelihood order,
// and stops at the first match. Cost is bounded: at most len(portProbes)
// short connections, each waiting clientFirstAnyPortWait.
func probeClientFirstAnyPort(ctx context.Context, addr string, r *PortResult) *ServiceInfo {
	for _, pp := range portProbes {
		if pp.port == r.Port || pp.portOnly {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		if si := runPortProbe(ctx, addr, pp, clientFirstAnyPortWait); si != nil {
			return si
		}
	}
	return nil
}

func runPortProbe(ctx context.Context, addr string, pp portProbe, wait time.Duration) *ServiceInfo {
	conn, err := dialProbe(ctx, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write(pp.payload); err != nil {
		return nil
	}
	buf := make([]byte, maxClientFirstReply)
	n, _ := conn.Read(buf)
	if n == 0 {
		return nil
	}
	// The reply answers our payload; it is not a greeting, so it is never
	// recorded as the port's banner (a Redis INFO reply's first line is a
	// RESP length prefix such as "$475"). The identification carries what
	// it proved.
	// An echo or reflecting service returns what it was sent; that proves
	// nothing about the protocol (an echoed "AMQP" header is not a broker).
	if bytes.Equal(buf[:n], pp.payload) || (len(pp.payload) >= 4 && bytes.HasPrefix(buf[:n], pp.payload)) {
		return nil
	}
	return pp.identify(buf[:n])
}

// mongoPortProbe returns the MongoDB client-first probe, for a port that
// identified itself as MongoDB by its answer to an HTTP request.
func mongoPortProbe() (portProbe, bool) {
	for _, pp := range portProbes {
		if pp.port == 27017 {
			return pp, true
		}
	}
	return portProbe{}, false
}
