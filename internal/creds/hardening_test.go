package creds

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serve runs handler for every accepted connection and returns host, port.
func serve(t *testing.T, handler func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestReadBoundedRejectsHugeLength(t *testing.T) {
	if _, err := readBounded(bytes.NewReader(nil), maxAuthPacketBytes+1); err == nil {
		t.Error("oversize length must be rejected before allocating")
	}
	if _, err := readBounded(bytes.NewReader([]byte("ab")), 10); err == nil {
		t.Error("short read must error")
	}
	got, err := readBounded(bytes.NewReader([]byte("abcdef")), 4)
	if err != nil || string(got) != "abcd" {
		t.Errorf("got %q %v", got, err)
	}
}

func TestMongoRejectsOversizedResponseLength(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		c.Read(buf)
		var hdr [16]byte
		binary.LittleEndian.PutUint32(hdr[0:4], 40*1024*1024) // announced, never sent
		binary.LittleEndian.PutUint32(hdr[12:16], 2013)
		c.Write(hdr[:])
		time.Sleep(200 * time.Millisecond)
	})
	hit, err := CheckMongoDB(context.Background(), host, port, nil)
	if err != nil || hit != nil {
		t.Fatalf("want clean no-hit, got %+v %v", hit, err)
	}
}

func TestFTPBannerWithoutNewlineIsBounded(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		chunk := bytes.Repeat([]byte("A"), 8192)
		for i := 0; i < 1000; i++ {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
	start := time.Now()
	_, err := CheckFTP(context.Background(), host, port, []Pair{{"anonymous", "x"}})
	if err == nil {
		t.Error("an endless unterminated banner must be an error")
	}
	if time.Since(start) > 4*time.Second {
		t.Errorf("not bounded: %v", time.Since(start))
	}
}

func TestFTPAcceptAnythingServerIsNotADefaultCredHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		c.Write([]byte("220 hi\r\n"))
		r := bufio.NewReader(c)
		r.ReadString('\n')
		c.Write([]byte("331 pw\r\n"))
		r.ReadString('\n')
		c.Write([]byte("230 ok\r\n"))
	})
	hit, err := CheckFTP(context.Background(), host, port, []Pair{{"admin", "admin"}})
	if err != nil || hit != nil {
		t.Fatalf("accept-anything server must not be a hit: %+v %v", hit, err)
	}
}

func TestRedisAcceptAnyAuthIsNotAHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(line, "PING") {
			c.Write([]byte("-NOAUTH Authentication required.\r\n"))
			return
		}
		c.Write([]byte("+OK\r\n"))
	})
	hit, err := CheckRedis(context.Background(), host, port, []Pair{{"", "redis"}})
	if err != nil || hit != nil {
		t.Fatalf("accept-any AUTH must not be a hit: %+v %v", hit, err)
	}
}
