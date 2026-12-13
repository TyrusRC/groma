package netutil

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadLineLimited(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("220 hello\r\nrest"))
	got, err := ReadLineLimited(r, 64)
	if err != nil || got != "220 hello\r\n" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestReadLineLimitedRejectsOverlong(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(strings.Repeat("A", 10000)))
	if _, err := ReadLineLimited(r, 100); err != ErrLineTooLong {
		t.Fatalf("want ErrLineTooLong, got %v", err)
	}
}

func TestReadLineLimitedEOFReturnsPartial(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("abc"))
	got, err := ReadLineLimited(r, 64)
	if err == nil || got != "abc" {
		t.Fatalf("got %q, %v", got, err)
	}
}
