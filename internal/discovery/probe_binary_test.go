package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

func TestMongoBuildInfoMsgIsWellFormed(t *testing.T) {
	m := mongoBuildInfoMsg()
	if int(binary.LittleEndian.Uint32(m)) != len(m) {
		t.Fatalf("message length %d != %d", binary.LittleEndian.Uint32(m), len(m))
	}
	if binary.LittleEndian.Uint32(m[12:]) != mongoOpMsg || binary.LittleEndian.Uint32(m[4:]) != 1 {
		t.Fatalf("header: % x", m[:16])
	}
	doc := m[mongoHeaderSz+5:]
	if int(binary.LittleEndian.Uint32(doc)) != len(doc) || doc[len(doc)-1] != 0 {
		t.Fatalf("BSON document length/terminator wrong: % x", doc)
	}
	if !bytes.Contains(doc, []byte("\x10buildinfo\x00\x01\x00\x00\x00")) || !bytes.Contains(doc, []byte("\x02$db\x00\x06\x00\x00\x00admin\x00")) {
		t.Fatalf("document content: % x", doc)
	}
}

// mongoReply builds an OP_MSG reply whose body holds {version: v, ok: 1.0}.
func mongoReply(v string) []byte {
	var doc bytes.Buffer
	doc.Write([]byte{0, 0, 0, 0})
	doc.WriteString("\x02version\x00")
	_ = binary.Write(&doc, binary.LittleEndian, int32(len(v)+1))
	doc.WriteString(v + "\x00")
	doc.WriteString("\x01ok\x00")
	doc.Write([]byte{0, 0, 0, 0, 0, 0, 0xf0, 0x3f})
	doc.WriteByte(0)
	d := doc.Bytes()
	binary.LittleEndian.PutUint32(d, uint32(len(d)))
	msg := make([]byte, 21, 21+len(d))
	binary.LittleEndian.PutUint32(msg[4:], 99)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
	msg = append(msg, d...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	return msg
}

func TestIdentifyMongo(t *testing.T) {
	si := identifyMongo(mongoReply("7.0.4"))
	if si == nil || si.Product != "MongoDB" || si.Version != "7.0.4" || si.Service != "mongodb" {
		t.Fatalf("got %+v", si)
	}
	if si := identifyMongo(mongoReply("not-a-version")); si == nil || si.Version != "" {
		t.Errorf("a junk version must be dropped, not reported: %+v", si)
	}
	wrongReq := mongoReply("7.0.4")
	binary.LittleEndian.PutUint32(wrongReq[8:], 42)
	for name, reply := range map[string][]byte{
		"http":          []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"short":         {1, 2, 3},
		"other request": wrongReq,
	} {
		if si := identifyMongo(reply); si != nil {
			t.Errorf("%s: %+v", name, si)
		}
	}
	// A hostile length prefix must not read past the reply.
	evil := mongoReply("7.0.4")
	i := bytes.Index(evil, []byte("\x02version\x00")) + len("\x02version\x00")
	binary.LittleEndian.PutUint32(evil[i:], 0x7fffffff)
	if si := identifyMongo(evil); si == nil || si.Version != "" {
		t.Errorf("oversized string length: %+v", si)
	}
}

// amqpStart builds a Connection.Start frame with the given server properties.
func amqpStart(props map[string]string) []byte {
	var table bytes.Buffer
	for _, k := range []string{"product", "version", "platform"} {
		v, ok := props[k]
		if !ok {
			continue
		}
		table.WriteByte(byte(len(k)))
		table.WriteString(k)
		table.WriteByte('S')
		_ = binary.Write(&table, binary.BigEndian, uint32(len(v)))
		table.WriteString(v)
	}
	var payload bytes.Buffer
	_ = binary.Write(&payload, binary.BigEndian, uint16(10))
	_ = binary.Write(&payload, binary.BigEndian, uint16(10))
	payload.Write([]byte{0, 9})
	_ = binary.Write(&payload, binary.BigEndian, uint32(table.Len()))
	payload.Write(table.Bytes())
	var f bytes.Buffer
	f.Write([]byte{1, 0, 0})
	_ = binary.Write(&f, binary.BigEndian, uint32(payload.Len()))
	f.Write(payload.Bytes())
	f.WriteByte(0xce)
	return f.Bytes()
}

func TestIdentifyAMQP(t *testing.T) {
	si := identifyAMQP(amqpStart(map[string]string{"product": "RabbitMQ", "version": "3.12.10", "platform": "Erlang/OTP 26"}))
	if si == nil || si.Product != "RabbitMQ" || si.Version != "3.12.10" || si.Service != "rabbitmq" || len(si.CPEs) != 1 {
		t.Fatalf("rabbitmq: %+v", si)
	}
	si = identifyAMQP(amqpStart(map[string]string{"product": "QpidBroker"}))
	if si == nil || si.Product != "QpidBroker" || si.Service != "amqp" || len(si.CPEs) != 0 {
		t.Errorf("other broker: %+v", si)
	}
	if si := identifyAMQP([]byte("AMQP\x00\x01\x00\x00")); si == nil || si.Service != "amqp" {
		t.Errorf("protocol-header refusal: %+v", si)
	}
	if si := identifyAMQP([]byte("HTTP/1.1 400 Bad Request\r\n")); si != nil {
		t.Errorf("http: %+v", si)
	}
}

func TestIdentifyZooKeeper(t *testing.T) {
	si := identifyZooKeeper([]byte("Zookeeper version: 3.9.1-a7e3f2a0, built on 2023-10-05 10:34 UTC\nLatency min/avg/max: 0/0.0/0\n"))
	if si == nil || si.Product != "ZooKeeper" || si.Version != "3.9.1" {
		t.Errorf("srvr reply: %+v", si)
	}
	if si := identifyZooKeeper([]byte("srvr is not executed because it is not in the whitelist.\n")); si == nil || si.Service != "zookeeper" {
		t.Errorf("whitelist refusal: %+v", si)
	}
	if si := identifyZooKeeper([]byte("SSH-2.0-OpenSSH_9.6\r\n")); si != nil {
		t.Errorf("a non-ZooKeeper reply must not be ZooKeeper: %+v", si)
	}
}

func TestNewPortProbesEndToEnd(t *testing.T) {
	cases := []struct {
		name, product, version string
		wellKnown              int
		reply                  []byte
	}{
		{"mongodb", "MongoDB", "6.0.12", 27017, mongoReply("6.0.12")},
		{"rabbitmq", "RabbitMQ", "3.13.0", 5672, amqpStart(map[string]string{"product": "RabbitMQ", "version": "3.13.0"})},
		{"zookeeper", "ZooKeeper", "3.8.3", 2181, []byte("Zookeeper version: 3.8.3-6ad6d364, built on 2023-10-05\n")},
	}
	for _, c := range cases {
		addr, _ := serve(t, c.reply)
		r := &PortResult{Port: c.wellKnown, Open: true, Checked: true}
		si := probeByPort(context.Background(), addr, r)
		if si == nil || si.Product != c.product || si.Version != c.version {
			t.Errorf("%s: got %+v", c.name, si)
		}
	}
}

func FuzzIdentifyBinaryReplies(f *testing.F) {
	f.Add(mongoReply("7.0.4"))
	f.Add(amqpStart(map[string]string{"product": "RabbitMQ", "version": "3.12.10"}))
	f.Add([]byte("Zookeeper version: 3.8.3\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, id := range []func([]byte) *ServiceInfo{identifyMongo, identifyAMQP, identifyZooKeeper} {
			if si := id(b); si != nil && len(si.Version) > 64 {
				t.Fatalf("unbounded version %q", si.Version)
			}
		}
	})
}
