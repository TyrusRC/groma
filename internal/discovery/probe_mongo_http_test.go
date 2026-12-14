package discovery

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

// MongoDB answers an HTTP request on its native port with an HTTP page
// saying so; on a non-default port that must not be labelled "http".
func TestProbeHTTPRecognisesMongoNativePortOnAnyPort(t *testing.T) {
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
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 512)
				if n, _ := c.Read(buf); n > 4 && string(buf[:3]) == "GET" {
					_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.\n"))
				}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeHTTP(context.Background(), net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), r)
	if si == nil || si.Service != "mongodb" || si.Product != "MongoDB" {
		t.Fatalf("want MongoDB, got %+v", si)
	}
}
