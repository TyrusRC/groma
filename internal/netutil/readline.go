// Package netutil holds small helpers for reading from untrusted sockets.
package netutil

import (
	"bufio"
	"errors"
)

// MaxLineBytes caps a single protocol line read from a remote peer.
const MaxLineBytes = 4096

// ErrLineTooLong is returned when a peer sends more than the limit without a newline.
var ErrLineTooLong = errors.New("netutil: line exceeds limit")

// ReadLineLimited reads one '\n'-terminated line of at most limit bytes
// (including the newline). Unlike bufio.Reader.ReadString it never buffers
// more than limit bytes, so a peer streaming bytes without a newline cannot
// exhaust memory. A limit <= 0 means MaxLineBytes.
func ReadLineLimited(r *bufio.Reader, limit int) (string, error) {
	if limit <= 0 {
		limit = MaxLineBytes
	}
	var line []byte
	for len(line) < limit {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		switch {
		case err == nil:
			if len(line) > limit {
				return "", ErrLineTooLong
			}
			return string(line), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return string(line), err
		}
	}
	return "", ErrLineTooLong
}
