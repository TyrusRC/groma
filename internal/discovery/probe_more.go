package discovery

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"

	"github.com/TyrusRC/groma/internal/netutil"
)

// Client-first identification probes written from the protocol
// specifications. Each only asks what the server answers before any login.

// MQTTConnectPacket is an MQTT 3.1.1 CONNECT with a clean session, a 10 s
// keep-alive and no credentials. clientID must be shorter than 100 bytes.
func MQTTConnectPacket(clientID string) []byte {
	body := []byte{0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x0a, 0x00, byte(len(clientID))}
	body = append(body, clientID...)
	return append([]byte{0x10, byte(len(body))}, body...)
}

// identifyMQTT recognises a CONNACK, whatever its return code.
func identifyMQTT(reply []byte) *ServiceInfo {
	if len(reply) >= 4 && reply[0] == 0x20 && reply[1] == 0x02 && reply[2] <= 1 && reply[3] <= 5 {
		return &ServiceInfo{Product: "mqtt", Service: "mqtt"}
	}
	return nil
}

// mssqlPrelogin (MS-TDS 2.2.6.5) offers VERSION and ENCRYPTION options.
var mssqlPrelogin = []byte{
	0x12, 0x01, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00, // header: PRELOGIN, length 26
	0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION at 11, 6 bytes
	0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at 17, 1 byte
	0xff,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // client version
	0x02, // encryption not supported
}

// identifyMSSQL reads the VERSION option of a PRELOGIN response.
func identifyMSSQL(reply []byte) *ServiceInfo {
	if len(reply) < 9 || reply[0] != 0x04 {
		return nil
	}
	data := reply[8:]
	for i := 0; i+5 <= len(data) && data[i] != 0xff; i += 5 {
		if data[i] != 0x00 {
			continue
		}
		off := int(binary.BigEndian.Uint16(data[i+1:]))
		if off+4 > len(data) || data[off] == 0 {
			return nil
		}
		return &ServiceInfo{
			Product: "Microsoft SQL Server",
			Version: fmt.Sprintf("%d.%d.%d", data[off], data[off+1], binary.BigEndian.Uint16(data[off+2:])),
			CPEs:    []string{"cpe:/a:microsoft:sql_server"},
			Service: "mssql",
		}
	}
	return nil
}

// ber encodes one short-form BER element (content under 128 bytes).
func ber(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	return append([]byte{tag, byte(len(body))}, body...)
}

// ldapRootDSEQuery is an anonymous base-object search of the root DSE for
// the attributes that name the implementation (RFC 4511 section 4.5.1).
func ldapRootDSEQuery() []byte {
	attr := func(s string) []byte { return ber(0x04, []byte(s)) }
	search := ber(0x63,
		ber(0x04),               // base DN: root
		ber(0x0a, []byte{0x00}), // scope: baseObject
		ber(0x0a, []byte{0x00}), // never dereference aliases
		ber(0x02, []byte{0x01}), // size limit
		ber(0x02, []byte{0x05}), // time limit
		ber(0x01, []byte{0x00}), // types only: false
		ber(0x87, []byte("objectClass")),
		ber(0x30, attr("objectClass"), attr("vendorName"), attr("vendorVersion"), attr("forestFunctionality")),
	)
	return ber(0x30, ber(0x02, []byte{0x01}), search)
}

var ldapVersionRe = regexp.MustCompile(`\d+\.\d+(?:\.\d+)*`)

// identifyLDAP recognises an LDAP response to message 1 and names the
// directory from its root DSE.
func identifyLDAP(reply []byte) *ServiceInfo {
	if len(reply) < 8 || reply[0] != 0x30 || !bytes.Contains(reply[:min(len(reply), 12)], []byte{0x02, 0x01, 0x01}) {
		return nil
	}
	si := &ServiceInfo{Product: "ldap", Service: "ldap"}
	switch {
	case bytes.Contains(reply, []byte("OpenLDAProotDSE")):
		si.Product, si.CPEs = "OpenLDAP", []string{"cpe:/a:openldap:openldap"}
	case bytes.Contains(reply, []byte("forestFunctionality")):
		si.Product, si.CPEs = "Active Directory", []string{"cpe:/a:microsoft:active_directory"}
	case bytes.Contains(reply, []byte("389-Directory")):
		si.Product, si.CPEs = "389 Directory Server", []string{"cpe:/a:fedoraproject:389_directory_server"}
		si.Version = ldapVersionRe.FindString(ldapAttribute(reply, "vendorVersion"))
	}
	return si
}

// ldapAttribute returns the first value of a returned attribute: the
// attribute name, then SET (0x31) holding an OCTET STRING.
func ldapAttribute(reply []byte, name string) string {
	i := bytes.Index(reply, []byte(name))
	if i < 0 {
		return ""
	}
	v := reply[i+len(name):]
	// Skip the SET and OCTET STRING headers, in short or long length form.
	for _, tag := range []byte{0x31, 0x04} {
		if len(v) < 2 || v[0] != tag {
			return ""
		}
		n := 2
		if v[1]&0x80 != 0 {
			n += int(v[1] & 0x7f)
		}
		if n > len(v) {
			return ""
		}
		if tag == 0x04 {
			size := 0
			if v[1]&0x80 == 0 {
				size = int(v[1])
			} else {
				for _, b := range v[2:n] {
					size = size<<8 | int(b)
				}
			}
			if size < 0 || size > len(v)-n {
				return ""
			}
			return netutil.SanitizeText(string(v[n:n+size]), 128)
		}
		v = v[n:]
	}
	return ""
}

// identifyCassandra recognises a SUPPORTED (or protocol ERROR) response frame.
func identifyCassandra(reply []byte) *ServiceInfo {
	if len(reply) >= 9 && reply[0]&0x80 != 0 && reply[0]&0x7f >= 3 && reply[0]&0x7f <= 6 && (reply[4] == 0x06 || reply[4] == 0x00) {
		return &ServiceInfo{Product: "Cassandra", CPEs: []string{"cpe:/a:apache:cassandra"}, Service: "cassandra"}
	}
	return nil
}

// identifyAJP recognises a CPong. An AJP connector reachable from the
// network is what Ghostcat (CVE-2020-1938) needs.
func identifyAJP(reply []byte) *ServiceInfo {
	if bytes.Equal(reply, []byte{'A', 'B', 0x00, 0x01, 0x09}) {
		return &ServiceInfo{Product: "ajp", Service: "ajp"}
	}
	return nil
}

// identifyRMI recognises a JRMP ProtocolAck followed by the endpoint the
// server saw us as (a length-prefixed host name and a port).
func identifyRMI(reply []byte) *ServiceInfo {
	if len(reply) >= 7 && reply[0] == 0x4e && int(binary.BigEndian.Uint16(reply[1:]))+7 == len(reply) {
		return &ServiceInfo{Product: "Java RMI", Service: "java-rmi"}
	}
	return nil
}

// kafkaAPIVersions is ApiVersions v0 with correlation id "grma".
var kafkaAPIVersions = []byte{
	0x00, 0x00, 0x00, 0x0f, // size
	0x00, 0x12, 0x00, 0x00, // api key 18, version 0
	'g', 'r', 'm', 'a', // correlation id
	0x00, 0x05, 'g', 'r', 'o', 'm', 'a',
}

func identifyKafka(reply []byte) *ServiceInfo {
	if len(reply) >= 10 && reply[0] == 0 && string(reply[4:8]) == "grma" && reply[8] == 0 {
		return &ServiceInfo{Product: "Apache Kafka", CPEs: []string{"cpe:/a:apache:kafka"}, Service: "kafka"}
	}
	return nil
}

const pptpCookie = "\x1a\x2b\x3c\x4d"

func pptpStartRequest() []byte {
	b := make([]byte, 156)
	binary.BigEndian.PutUint16(b[0:], 156) // length
	binary.BigEndian.PutUint16(b[2:], 1)   // control message
	copy(b[4:], pptpCookie)
	binary.BigEndian.PutUint16(b[8:], 1)       // Start-Control-Connection-Request
	binary.BigEndian.PutUint16(b[12:], 0x0100) // protocol 1.0
	binary.BigEndian.PutUint32(b[16:], 1)      // framing
	binary.BigEndian.PutUint32(b[20:], 1)      // bearer
	return b
}

// identifyPPTP reads the vendor string of a Start-Control-Connection-Reply.
// The firmware revision is not a product version, so none is reported.
func identifyPPTP(reply []byte) *ServiceInfo {
	if len(reply) < 92 || string(reply[4:8]) != pptpCookie || binary.BigEndian.Uint16(reply[8:]) != 2 {
		return nil
	}
	si := &ServiceInfo{Product: "PPTP", Service: "pptp"}
	if len(reply) >= 156 {
		vendor, _, _ := strings.Cut(string(reply[92:156]), "\x00")
		if v := netutil.SanitizeText(vendor, 64); v != "" {
			si.Note = "vendor string " + v
		}
	}
	return si
}

var openWireVersionRe = regexp.MustCompile(`ProviderVersion\x09\x00.(\d+\.\d+\.\d+)`)

// identifyOpenWire reads the WireFormatInfo an ActiveMQ broker sends as
// soon as a client connects.
func identifyOpenWire(raw []byte) *ServiceInfo {
	if len(raw) < 13 || raw[4] != 0x01 || string(raw[5:13]) != "ActiveMQ" {
		return nil
	}
	si := &ServiceInfo{Product: "ActiveMQ", CPEs: []string{"cpe:/a:apache:activemq"}, Service: "activemq"}
	if m := openWireVersionRe.FindSubmatch(raw); m != nil {
		si.Version = string(m[1])
	}
	return si
}
