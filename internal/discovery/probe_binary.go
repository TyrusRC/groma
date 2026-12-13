package discovery

import (
	"bytes"
	"encoding/binary"
	"regexp"

	"github.com/TyrusRC/groma/internal/netutil"
)

// Binary client-first probes: the request builders and reply parsers for
// protocols whose greeting is not a text line. Every parser is bounded by
// the reply slice and treats it as hostile (lengths are checked, never
// trusted).

const (
	mongoOpMsg    = 2013
	mongoOpReply  = 1
	mongoHeaderSz = 16
	// maxProbeString caps a length-prefixed string read from a reply.
	maxProbeString = 128
)

var probeVersionRe = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?`)

// mongoBuildInfoMsg builds an OP_MSG carrying {buildinfo: 1, $db: "admin"}.
func mongoBuildInfoMsg() []byte {
	var doc bytes.Buffer
	doc.Write([]byte{0, 0, 0, 0}) // document length, patched below
	doc.WriteByte(0x10)           // int32
	doc.WriteString("buildinfo\x00")
	_ = binary.Write(&doc, binary.LittleEndian, int32(1))
	doc.WriteByte(0x02) // string
	doc.WriteString("$db\x00")
	_ = binary.Write(&doc, binary.LittleEndian, int32(len("admin")+1))
	doc.WriteString("admin\x00")
	doc.WriteByte(0x00)
	d := doc.Bytes()
	binary.LittleEndian.PutUint32(d, uint32(len(d)))

	msg := make([]byte, mongoHeaderSz+4+1, mongoHeaderSz+4+1+len(d))
	binary.LittleEndian.PutUint32(msg[4:], 1)           // requestID
	binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg) // opCode
	// flagBits (4 zero bytes) and section kind 0 (body) are already zero.
	msg = append(msg, d...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	return msg
}

// identifyMongo recognises a MongoDB wire-protocol reply and reads the
// "version" string from a buildinfo answer.
func identifyMongo(reply []byte) *ServiceInfo {
	if len(reply) < mongoHeaderSz+5 {
		return nil
	}
	msgLen := binary.LittleEndian.Uint32(reply[0:])
	op := binary.LittleEndian.Uint32(reply[12:])
	if (op != mongoOpMsg && op != mongoOpReply) || msgLen < mongoHeaderSz || msgLen > 48<<20 {
		return nil
	}
	if binary.LittleEndian.Uint32(reply[8:]) != 1 { // responseTo our requestID
		return nil
	}
	si := &ServiceInfo{Product: "MongoDB", CPEs: []string{"cpe:/a:mongodb:mongodb"}, Service: "mongodb"}
	if v := bsonString(reply, "version"); probeVersionRe.MatchString(v) {
		si.Version = probeVersionRe.FindString(v)
	}
	return si
}

// bsonString finds a top-level-looking BSON string element named key
// (type 0x02) anywhere in b and returns its value, or "".
func bsonString(b []byte, key string) string {
	marker := append(append([]byte{0x02}, key...), 0x00)
	i := bytes.Index(b, marker)
	if i < 0 {
		return ""
	}
	rest := b[i+len(marker):]
	if len(rest) < 4 {
		return ""
	}
	n := int(binary.LittleEndian.Uint32(rest))
	if n < 1 || n > maxProbeString || len(rest) < 4+n || rest[4+n-1] != 0 {
		return ""
	}
	return netutil.SanitizeText(string(rest[4:4+n-1]), 64)
}

// identifyAMQP recognises an AMQP 0-9-1 Connection.Start frame (or a
// broker's protocol-header refusal) and reads the product and version from
// the server-properties table.
func identifyAMQP(reply []byte) *ServiceInfo {
	if bytes.HasPrefix(reply, []byte("AMQP")) && len(reply) >= 8 {
		// The broker does not speak 0-9-1 and answered with the version it
		// does speak: AMQP, implementation unknown.
		return &ServiceInfo{Product: "AMQP", Service: "amqp"}
	}
	// Method frame on channel 0, class 10 (connection), method 10 (start).
	if len(reply) < 11 || reply[0] != 1 || reply[1] != 0 || reply[2] != 0 ||
		binary.BigEndian.Uint16(reply[7:]) != 10 || binary.BigEndian.Uint16(reply[9:]) != 10 {
		return nil
	}
	product := amqpLongString(reply, "product")
	version := amqpLongString(reply, "version")
	si := &ServiceInfo{Product: "AMQP", Service: "amqp"}
	if product != "" {
		si.Product = product
	}
	if product == "RabbitMQ" {
		si.Service = "rabbitmq"
		si.CPEs = []string{"cpe:/a:vmware:rabbitmq"}
	}
	if probeVersionRe.MatchString(version) {
		si.Version = probeVersionRe.FindString(version)
	}
	return si
}

// amqpLongString finds a field-table entry <shortstr key>'S'<uint32 len><bytes>.
func amqpLongString(b []byte, key string) string {
	marker := append(append([]byte{byte(len(key))}, key...), 'S')
	i := bytes.Index(b, marker)
	if i < 0 {
		return ""
	}
	rest := b[i+len(marker):]
	if len(rest) < 4 {
		return ""
	}
	n := int(binary.BigEndian.Uint32(rest))
	if n < 1 || n > maxProbeString || len(rest) < 4+n {
		return ""
	}
	return netutil.SanitizeText(string(rest[4:4+n]), 64)
}

// identifyZooKeeper recognises the reply to "srvr": the version line, or
// the refusal a server sends when the command is not whitelisted.
func identifyZooKeeper(reply []byte) *ServiceInfo {
	line := trimBanner(firstLine(reply))
	if si := FingerprintBanner(line); si != nil && si.Service == "zookeeper" {
		return si
	}
	if bytes.HasPrefix(reply, []byte("srvr is not executed because it is not in the whitelist")) {
		return &ServiceInfo{Product: "ZooKeeper", CPEs: []string{"cpe:/a:apache:zookeeper"}, Service: "zookeeper"}
	}
	return nil
}
