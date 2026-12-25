// Package exposure asks services, read-only and without credentials, what
// they give an anonymous client. Every function is written from the public
// protocol specification, bounds what it reads and when it reads it, and
// separates two answers: the server refused (a zero result, nil error) and
// the question could not be settled (an error, which the caller reports as a
// coverage gap, never as clean).
//
// Everything here sends a protocol request, so none of it may run under
// --safe.
package exposure

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

const (
	dialTimeout = 5 * time.Second
	ioTimeout   = 5 * time.Second
)

// ErrInconclusive marks an answer that settles nothing: a temporary refusal,
// a cut-off reply or one that does not parse.
var ErrInconclusive = errors.New("inconclusive answer")

func inconclusive(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInconclusive}, args...)...)
}

// udpWait is how long one datagram reply is awaited (a var for tests).
var udpWait = 3 * time.Second

// dial opens a paced connection whose whole exchange is bounded by ioTimeout.
func dial(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := discovery.DialTCP(ctx, net.JoinHostPort(host, strconv.Itoa(port)), dialTimeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	return conn, nil
}

// readLine reads one line of at most max bytes from r.
func readLine(r *bufio.Reader, max int) (string, error) {
	var line []byte
	for len(line) < max {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		if b == '\n' {
			return string(line), nil
		}
		line = append(line, b)
	}
	return "", inconclusive("line longer than %d bytes", max)
}
