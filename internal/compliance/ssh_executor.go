package compliance

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// maxCommandOutput caps what one audited command may return, so a host that
// streams endlessly cannot exhaust memory.
const maxCommandOutput = 8 << 20 // 8 MiB

// ErrOutputTooLarge is returned when a command's output exceeds the cap.
var ErrOutputTooLarge = errors.New("command output exceeds limit")

// SSHExecutor runs every compliance command over one shared, already-
// authenticated SSH connection (internal/audit.Dial) — a real audit can
// have dozens of <custom_item> checks, and reconnecting per command would
// be both slow and noisy on the target.
type SSHExecutor struct {
	Client *ssh.Client
}

// limitedBuffer keeps at most limit bytes and records an overflow.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := b.limit - b.buf.Len()
	if len(p) > room {
		b.overflow = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil // keep draining so the remote command is not blocked
	}
	return b.buf.Write(p)
}

func (e *SSHExecutor) RunCommand(ctx context.Context, cmd string) (string, error) {
	session, err := e.Client.NewSession()
	if err != nil {
		return "", fmt.Errorf("opening SSH session: %w", err)
	}
	defer session.Close()

	out := &limitedBuffer{limit: maxCommandOutput}
	session.Stdout = out
	session.Stderr = out

	// Closing the session on ctx cancel unblocks Run.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			session.Close()
		case <-stop:
		}
	}()

	runErr := session.Run(cmd)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return out.buf.String(), ctxErr
	}
	if out.overflow {
		return out.buf.String(), ErrOutputTooLarge
	}
	return out.buf.String(), runErr
}
