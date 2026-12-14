package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

// A TLS port that completes the handshake but drops the first HTTP request
// (a loaded front end) is asked once more before settling for plain "tls".
func TestProbeTLSRetriesAfterDroppedHTTPRequest(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				if conns.Add(1) == 1 {
					return // first connection: handshake, then silence
				}
				if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nServer: retrytest\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeTLS(context.Background(), net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), r)
	if si == nil || si.Service != "https" {
		t.Fatalf("want https after the retry, got %+v", si)
	}
}
