// Package creds implements groma's default/weak-credential check — the
// same "does this service still have its vendor default password"
// control test Nessus/OpenVAS ship as a plugin family.
//
// This is a BOUNDED, opt-in control test, not a brute-force or
// credential-stuffing attack: each service gets a short, curated list of
// well-known default pairs (vendor defaults, not a dictionary), the
// first accepted pair stops the probe immediately, and every attempt is
// rate-limited. The goal is "prove the control is absent," the same
// distinction Praetor's hunting rules draw between auth-control testing
// (in scope) and account takeover brute force (not).
package creds

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"time"
)

// Pair is one username/password combination to try.
type Pair struct {
	User     string
	Password string
}

// DefaultPairs is the curated, intentionally short list of vendor/common
// default credentials per service. Each list is small on purpose — this
// checks for well-known defaults left unchanged, not a password spray.
// Pairs are sourced from SecLists' Default-Credentials and common vendor
// documentation (https://github.com/danielmiessler/SecLists), filtered
// to the most frequently seen vendor defaults.
var DefaultPairs = map[string][]Pair{
	"ssh": {
		{"root", "root"},
		{"root", "toor"},
		{"root", "password"},
		{"root", "calvin"},
		{"root", "alpine"},
		{"admin", "admin"},
		{"ubuntu", "ubuntu"},
		{"pi", "raspberry"},
		{"vagrant", "vagrant"},
		{"ubnt", "ubnt"},
	},
	"ftp": {
		{"anonymous", "anonymous"},
		{"anonymous", ""},
		{"ftp", "ftp"},
		{"ftp", ""},
		{"ftpuser", "password"},
		{"admin", "admin"},
		{"admin", "password"},
	},
	"postgres": {
		{"postgres", "postgres"},
		{"postgres", "password"},
		{"postgres", "admin"},
		{"postgres", ""},
		{"admin", "admin"},
	},
	"mysql": {
		{"root", ""},
		{"root", "root"},
		{"root", "mysql"},
		{"root", "password"},
		{"root", "toor"},
		{"root", "changeme"},
		{"admin", "admin"},
	},
	"redis": {
		// Redis < 6 is password-only (no username). User="" means the
		// checker sends AUTH <password>; User="default" tries Redis 6+
		// ACL mode (AUTH default <password>) as a fallback.
		{"", "redis"},
		{"", "password"},
		{"", "foobared"},
		{"", "changeme"},
		{"default", "redis"},
		{"default", "password"},
		{"default", "foobared"},
	},
	"mongodb": {
		{"", ""},
	},
	"mssql": {
		{"sa", ""},
		{"sa", "sa"},
		{"sa", "password"},
		{"sa", "Password1"},
		{"sa", "Password123"},
		{"sa", "changeme"},
	},
	"vnc": {
		{"", "password"},
		{"", "1234"},
		{"", "admin"},
		{"", "vnc"},
		{"", "winterm"},
	},
	"ldap": {
		{"cn=admin,dc=example,dc=com", "admin"},
		{"cn=admin,dc=example,dc=com", "password"},
		{"cn=Manager,dc=example,dc=com", "secret"},
		{"admin", "admin"},
		{"admin", "password"},
	},
	"snmp": {
		{"", "public"},
		{"", "private"},
		{"", "community"},
		{"", "snmp"},
		{"", "default"},
	},
	"telnet": {
		{"root", "root"},
		{"root", ""},
		{"root", "password"},
		{"root", "admin"},
		{"admin", "admin"},
		{"admin", "password"},
		{"user", "user"},
	},
	"smtp": {
		{"admin", "admin"},
		{"admin", "password"},
		{"postmaster", "password"},
	},
	"memcached": {
		{"", ""},
	},
	// --- HTTP-based infrastructure services ---
	"elasticsearch": {
		{"", ""},
		{"elastic", "changeme"},
		{"elastic", "elastic"},
		{"admin", "admin"},
	},
	"couchdb": {
		{"admin", "admin"},
		{"admin", "password"},
		{"admin", ""},
	},
	"tomcat": {
		{"tomcat", "tomcat"},
		{"admin", "admin"},
		{"manager", "manager"},
		{"admin", "password"},
		{"tomcat", "s3cret"},
	},
	"jenkins": {
		{"", ""},
		{"admin", "admin"},
		{"admin", "password"},
		{"admin", "jenkins"},
	},
	"grafana": {
		{"admin", "admin"},
		{"admin", "password"},
		{"admin", "grafana"},
	},
	"rabbitmq": {
		{"guest", "guest"},
		{"admin", "admin"},
		{"rabbitmq", "rabbitmq"},
	},
	"docker": {
		{"", ""},
	},
	"kubernetes": {
		{"", ""},
	},
	"consul": {
		{"", ""},
	},
	"minio": {
		{"minioadmin", "minioadmin"},
		{"minio", "minio123"},
		{"admin", "password"},
	},
	"portainer": {
		{"", ""},
		{"admin", "admin"},
		{"admin", "password"},
	},
	"traefik": {
		{"", ""},
	},
	"prometheus": {
		{"", ""},
	},
	"harbor": {
		{"admin", "Harbor12345"},
		{"admin", "admin"},
		{"admin", "password"},
	},
	"argocd": {
		{"admin", "admin"},
		{"admin", "argocd"},
		{"admin", "password"},
	},
	"gitea": {
		{"", ""},
		{"gitea", "gitea"},
		{"admin", "admin"},
	},
	// --- AI/ML & modern "vibe coder" services ---
	"jupyter": {
		{"", ""},
		{"", "jupyter"},
		{"", "password"},
	},
	"ollama": {
		{"", ""},
	},
	"chromadb": {
		{"", ""},
	},
	"qdrant": {
		{"", ""},
		{"", "qdrant"},
		{"", "password"},
	},
	"airflow": {
		{"airflow", "airflow"},
		{"admin", "admin"},
		{"admin", "password"},
	},
	"metabase": {
		{"", ""},
		{"admin@metabase.local", "metabot1"},
	},
	"n8n": {
		{"", ""},
		{"admin", "admin"},
	},
	"mlflow": {
		{"", ""},
	},
	"weaviate": {
		{"", ""},
	},
	"keycloak": {
		{"admin", "admin"},
		{"admin", "password"},
		{"admin", "Pa55w0rd"},
	},
	"neo4j": {
		{"neo4j", "neo4j"},
		{"neo4j", "password"},
		{"neo4j", "admin"},
	},
	"influxdb": {
		{"", ""},
		{"admin", "admin"},
		{"admin", "password"},
	},
}

func init() {
	DefaultPairs["sftp"] = DefaultPairs["ssh"]
	DefaultPairs["postgresql"] = DefaultPairs["postgres"]
	DefaultPairs["mariadb"] = DefaultPairs["mysql"]
	for service, pairs := range DefaultPairs {
		DefaultPairs[service] = normalizePairs(pairs)
	}
}

// maxPairsPerService hard-caps how many credential pairs any single
// service is ever tried with. This is a default-credential control test,
// not a password spray, and a small cap also keeps us under typical
// account-lockout thresholds.
const maxPairsPerService = 10

// normalizePairs removes duplicate pairs (order preserved) and truncates
// the list to maxPairsPerService. It returns a new slice.
func normalizePairs(pairs []Pair) []Pair {
	seen := make(map[Pair]bool, len(pairs))
	out := make([]Pair, 0, len(pairs))
	for _, p := range pairs {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) == maxPairsPerService {
			break
		}
	}
	return out
}

// PairsFor returns the capped, de-duplicated default pairs for a service.
func PairsFor(service string) []Pair {
	return normalizePairs(DefaultPairs[service])
}

// Hit is a confirmed default-credential finding.
type Hit struct {
	Service  string
	User     string
	Password string
	// NoAuth is set when the service answered without any credential at
	// all (no authentication configured), as opposed to accepting a
	// default pair.
	NoAuth bool
	// Evidence is a short, sanitized description of what answered (for a
	// NoAuth hit), never data read from the service beyond a version.
	Evidence string
}

// attemptDelay is the pause between individual login attempts — gentle
// by default, never a flood (CLAUDE.md: "no abusive code").
var attemptDelay = 300 * time.Millisecond

// Check runs the registered checker for service, if any. A nil, nil
// result means "no checker for this service" — not "no default creds
// found" — callers must not conflate the two.
func Check(ctx context.Context, service, host string, port int) (*Hit, error) {
	checker, ok := Lookup(service)
	if !ok {
		return nil, nil
	}
	pairs := PairsFor(service)
	if len(pairs) == 0 {
		return nil, nil
	}
	return checker.Check(ctx, host, port, pairs)
}

// ErrLockoutSuspected is returned when the target repeatedly signals an
// account lockout or throttle; the probe stops rather than risk locking
// real accounts.
var ErrLockoutSuspected = errors.New("creds: target signalled lockout or throttling; stopping")

// maxConsecutiveLockoutSignals is how many back-to-back lockout/throttle
// replies are tolerated before the probe stops.
const maxConsecutiveLockoutSignals = 2

var lockoutMarkers = []string{
	"locked", "lockout", "too many", "throttl", "rate limit",
	"temporarily", "try again later", "blocked", "banned",
}

// looksLikeLockout reports whether a protocol reply reads like an account
// lockout or brute-force throttle message.
func looksLikeLockout(reply string) bool {
	lower := strings.ToLower(reply)
	for _, marker := range lockoutMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// lockoutGuard counts consecutive lockout signals across attempts.
type lockoutGuard struct{ consecutive int }

// record notes whether the last attempt signalled lockout and returns
// ErrLockoutSuspected once the consecutive limit is reached.
func (g *lockoutGuard) record(signalled bool) error {
	if !signalled {
		g.consecutive = 0
		return nil
	}
	g.consecutive++
	if g.consecutive >= maxConsecutiveLockoutSignals {
		return ErrLockoutSuspected
	}
	return nil
}

func sleepBetweenAttempts(ctx context.Context) error {
	select {
	case <-time.After(attemptDelay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// randomToken returns a random string for negative-control credentials: a
// value no real account or default list can contain.
func randomToken() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("creds: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// maxAuthPacketBytes caps any length a peer announces during an auth
// handshake. Real handshake/ping replies are a few hundred bytes; the cap
// keeps an attacker-chosen length from driving a large allocation.
const maxAuthPacketBytes = 1 << 20

// readBounded reads exactly n bytes from r, growing the buffer only as data
// actually arrives, so a peer that announces n and then stalls costs memory
// proportional to what it really sent, not to n.
func readBounded(r io.Reader, n int) ([]byte, error) {
	if n < 0 || n > maxAuthPacketBytes {
		return nil, fmt.Errorf("creds: length %d out of range", n)
	}
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, r, int64(n)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// errSignalsLockout reports whether a handshake error from a line-less
// protocol (SSH) reads like a throttle: an explicit "too many" message or
// the peer dropping the connection mid-auth, which sshd does once
// MaxAuthTries or a connection rate limit is hit.
func errSignalsLockout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"connection reset", "broken pipe", "connection closed", "max auth"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return looksLikeLockout(msg)
}
