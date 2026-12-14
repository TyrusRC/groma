package discovery

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestClientFirstProbesIgnoreEchoServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if si := probePort(ctx, "127.0.0.1", &PortResult{Port: port, Open: true, Checked: true}); si != nil && si.Service == "amqp" {
		t.Fatalf("echo server identified as %+v", si)
	}
}
