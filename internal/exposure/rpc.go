package exposure

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/TyrusRC/groma/internal/netutil"
)

// ONC RPC (RFC 5531) over TCP, the portmapper (RFC 1833) and the NFS MOUNT
// protocol (RFC 1813 appendix I). Only the DUMP and EXPORT procedures are
// called: both list configuration and change nothing.

const (
	progPortmap = 100000
	progNFS     = 100003
	progMount   = 100005

	procPortmapDump = 4
	procMountExport = 5

	maxRPCReply  = 64 << 10
	maxRPCList   = 256
	maxRPCString = 1024
)

// Mapping is one portmapper registration.
type Mapping struct {
	Program, Version, Protocol, Port uint32
}

// Export is one directory a mount daemon offers, with the client groups
// allowed to mount it (none means everyone).
type Export struct {
	Dir    string
	Groups []string
}

// xdr decodes big-endian RPC data; the first short read makes every later
// one fail, so a caller checks bad once.
type xdr struct {
	b   []byte
	bad bool
}

func (x *xdr) uint32() uint32 {
	if x.bad || len(x.b) < 4 {
		x.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(x.b)
	x.b = x.b[4:]
	return v
}

func (x *xdr) opaque(max uint32) string {
	n := x.uint32()
	padded := (n + 3) &^ 3
	if x.bad || n > max || uint64(padded) > uint64(len(x.b)) {
		x.bad = true
		return ""
	}
	s := string(x.b[:n])
	x.b = x.b[padded:]
	return s
}

// rpcCall makes one call with AUTH_NONE. refused reports a reply that turns
// the caller away (RPC_DENIED or a program that is not served).
func rpcCall(ctx context.Context, host string, port int, prog, vers, proc uint32) (result *xdr, refused bool, err error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	var xidBytes [4]byte
	_, _ = rand.Read(xidBytes[:])
	xid := binary.BigEndian.Uint32(xidBytes[:])
	words := []uint32{0x80000000 | 40, xid, 0 /* call */, 2, prog, vers, proc, 0, 0, 0, 0}
	msg := make([]byte, 0, 4*len(words))
	for _, w := range words {
		msg = binary.BigEndian.AppendUint32(msg, w)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, false, err
	}

	var reply []byte
	for fragments := 0; ; fragments++ {
		var mark [4]byte
		if _, err := io.ReadFull(conn, mark[:]); err != nil {
			return nil, false, err
		}
		m := binary.BigEndian.Uint32(mark[:])
		n := int(m & 0x7fffffff)
		if fragments >= 16 || n > maxRPCReply-len(reply) {
			return nil, false, inconclusive("RPC reply larger than %d bytes", maxRPCReply)
		}
		part := make([]byte, n)
		if _, err := io.ReadFull(conn, part); err != nil {
			return nil, false, err
		}
		reply = append(reply, part...)
		if m&0x80000000 != 0 {
			break
		}
	}

	x := &xdr{b: reply}
	gotXID, msgType, replyStat := x.uint32(), x.uint32(), x.uint32()
	if x.bad || gotXID != xid || msgType != 1 {
		return nil, false, inconclusive("not an RPC reply to this call")
	}
	if replyStat != 0 {
		return nil, true, nil
	}
	x.uint32() // verifier flavor
	x.opaque(400)
	stat := x.uint32()
	switch {
	case x.bad:
		return nil, false, inconclusive("truncated RPC reply")
	case stat == 5: // SYSTEM_ERR
		return nil, false, inconclusive("RPC server reported a system error")
	case stat != 0:
		return nil, true, nil
	}
	return x, false, nil
}

// PortmapDump lists the programs registered with the portmapper.
func PortmapDump(ctx context.Context, host string, port int) ([]Mapping, error) {
	x, refused, err := rpcCall(ctx, host, port, progPortmap, 2, procPortmapDump)
	if err != nil || refused {
		return nil, err
	}
	var out []Mapping
	for x.uint32() == 1 {
		if len(out) == maxRPCList {
			return out, inconclusive("more than %d registrations", maxRPCList)
		}
		out = append(out, Mapping{x.uint32(), x.uint32(), x.uint32(), x.uint32()})
	}
	if x.bad {
		return nil, inconclusive("truncated portmapper dump")
	}
	return out, nil
}

// MountPort picks the TCP port of the mount daemon from a dump and the
// highest protocol version registered on it. registered reports a mount
// daemon on any transport.
func MountPort(dump []Mapping) (port int, version uint32, registered bool) {
	for _, m := range dump {
		if m.Program != progMount {
			continue
		}
		registered = true
		if m.Protocol == 6 && m.Port >= 1 && m.Port <= 65535 && m.Version > version {
			port, version = int(m.Port), m.Version
		}
	}
	return port, version, registered
}

// MountExports lists the exports of the mount daemon on port.
func MountExports(ctx context.Context, host string, port int, version uint32) ([]Export, error) {
	x, refused, err := rpcCall(ctx, host, port, progMount, version, procMountExport)
	if err != nil || refused {
		return nil, err
	}
	var out []Export
	for x.uint32() == 1 {
		if len(out) == maxRPCList {
			return out, inconclusive("more than %d exports", maxRPCList)
		}
		e := Export{Dir: netutil.SanitizeText(x.opaque(maxRPCString), 200)}
		for x.uint32() == 1 {
			if len(e.Groups) == maxRPCList {
				return out, inconclusive("more than %d groups on one export", maxRPCList)
			}
			e.Groups = append(e.Groups, netutil.SanitizeText(x.opaque(maxRPCString), 128))
		}
		out = append(out, e)
	}
	if x.bad {
		return nil, inconclusive("truncated export list")
	}
	return out, nil
}

// WorldReadable reports an export any client may mount.
func (e Export) WorldReadable() bool {
	if len(e.Groups) == 0 {
		return true
	}
	for _, g := range e.Groups {
		switch g {
		case "*", "(everyone)", "everyone", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0":
			return true
		}
	}
	return false
}
