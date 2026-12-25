package exposure

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"

	"github.com/TyrusRC/groma/internal/discovery"
)

// MQTTAnonymous sends an MQTT 3.1.1 CONNECT with no credentials and reports
// whether the broker accepts it. Nothing is subscribed or published, the
// session is clean, and an accepted one is closed with DISCONNECT.
func MQTTAnonymous(ctx context.Context, host string, port int, useTLS bool) (bool, error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if useTLS {
		conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- inspecting an authorised target
	}
	var id [6]byte
	_, _ = rand.Read(id[:])
	if _, err := conn.Write(discovery.MQTTConnectPacket("groma-" + hex.EncodeToString(id[:]))); err != nil {
		return false, err
	}
	var ack [4]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return false, err
	}
	if ack[0] != 0x20 || ack[1] != 0x02 {
		return false, inconclusive("not an MQTT CONNACK")
	}
	switch ack[3] {
	case 0:
		_, _ = conn.Write([]byte{0xe0, 0x00})
		return true, nil
	case 2, 4, 5: // identifier rejected, bad credentials, not authorised
		return false, nil
	}
	// 1: unsupported protocol level; 3: server unavailable.
	return false, inconclusive("MQTT CONNACK return code %d", ack[3])
}
