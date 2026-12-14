package discovery

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/core"
)

// synAckWithOptions builds a raw IPv4 SYN+ACK with the given TTL, DF bit,
// window and TCP option bytes.
func synAckWithOptions(ttl uint8, df bool, window uint16, opts []byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, tcpOptEOL)
	}
	pkt := make([]byte, 20+20+len(opts))
	pkt[0] = 0x45
	pkt[8] = ttl
	if df {
		pkt[6] = 0x40
	}
	pkt[9] = 6
	copy(pkt[12:16], []byte{198, 51, 100, 7})
	t := pkt[20:]
	binary.BigEndian.PutUint16(t[0:], 22)
	binary.BigEndian.PutUint16(t[2:], 61000)
	t[12] = byte((20+len(opts))/4) << 4
	t[13] = tcpFlagSYN | tcpFlagACK
	binary.BigEndian.PutUint16(t[14:], window)
	copy(t[20:], opts)
	return pkt
}

// Linux's SYN+ACK option layout: MSS, SACK-permitted, timestamps, NOP, WS.
var linuxSynAckOpts = []byte{
	tcpOptMSS, 4, 0x05, 0xb4,
	tcpOptSACKPerm, 2,
	tcpOptTimestamp, 10, 0, 0, 0, 1, 0, 0, 0, 2,
	tcpOptNOP,
	tcpOptWScale, 3, 7,
}

// Windows' common SYN+ACK layout: MSS, NOP, WS, NOP, NOP, SACK-permitted.
var windowsSynAckOpts = []byte{
	tcpOptMSS, 4, 0x05, 0xb4,
	tcpOptNOP,
	tcpOptWScale, 3, 8,
	tcpOptNOP, tcpOptNOP,
	tcpOptSACKPerm, 2,
}

func TestParseIPv4TCPReadsSynAckStack(t *testing.T) {
	r, ok := parseIPv4TCP(synAckWithOptions(52, true, 65160, linuxSynAckOpts))
	if !ok || !r.open {
		t.Fatalf("not parsed as SYN+ACK: %+v", r)
	}
	st := r.stack
	if st.TTL != 52 || !st.DF || st.Window != 65160 || st.Options != "M,S,T,N,W" ||
		st.MSS != 1460 || st.WScale != 7 || !st.SACK || !st.Timestamps {
		t.Errorf("stack: %+v", st)
	}
	if st.InitialTTL() != 64 {
		t.Errorf("initial TTL: %d", st.InitialTTL())
	}
}

func TestParseStackSurvivesMalformedOptions(t *testing.T) {
	for _, opts := range [][]byte{
		{tcpOptMSS},                 // kind without length
		{tcpOptMSS, 1, 0, 0},        // length below 2
		{tcpOptTimestamp, 40, 0, 0}, // length past the end
		{tcpOptNOP, tcpOptNOP, tcpOptNOP, tcpOptNOP},
	} {
		r, ok := parseIPv4TCP(synAckWithOptions(64, false, 1, opts))
		if !ok || !r.open {
			t.Errorf("% x: a SYN+ACK with odd options is still open", opts)
		}
	}
	// A data offset larger than the segment must not be trusted.
	pkt := synAckWithOptions(64, false, 1, nil)
	pkt[32] = 15 << 4
	if r, ok := parseIPv4TCP(pkt); !ok || r.stack.Options != "" {
		t.Errorf("bogus data offset: %+v", r)
	}
}

func TestInitialTTLBuckets(t *testing.T) {
	for ttl, want := range map[uint8]int{1: 32, 32: 32, 33: 64, 64: 64, 113: 128, 128: 128, 200: 255, 255: 255} {
		if got := (TCPStack{TTL: ttl}).InitialTTL(); got != want {
			t.Errorf("TTL %d: %d, want %d", ttl, got, want)
		}
	}
}

func stackOf(pkt []byte) *TCPStack {
	r, _ := parseIPv4TCP(pkt)
	return &r.stack
}

func TestGuessOS(t *testing.T) {
	linuxStack := stackOf(synAckWithOptions(52, true, 65160, linuxSynAckOpts))
	windowsStack := stackOf(synAckWithOptions(116, true, 8192, windowsSynAckOpts))
	ttlOnly128 := &TCPStack{TTL: 120, WScale: -1, Options: "M"}

	cases := []struct {
		name           string
		ports          []PortResult
		products       map[int]string
		family, inName string
		minConf        int
		maxConf        int
	}{
		{
			name:   "ubuntu ssh banner alone",
			ports:  []PortResult{{Port: 22, Open: true, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}},
			family: "Linux", inName: "Ubuntu", minConf: 70, maxConf: 80,
		},
		{
			name:   "ubuntu banner backed by a linux stack",
			ports:  []PortResult{{Port: 22, Open: true, Stack: linuxStack, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}},
			family: "Linux", inName: "Ubuntu", minConf: 80, maxConf: 95,
		},
		{
			name:   "linux stack alone",
			ports:  []PortResult{{Port: 80, Open: true, Stack: linuxStack}},
			family: "Linux", minConf: 50, maxConf: 60,
		},
		{
			name:   "TTL alone stays low",
			ports:  []PortResult{{Port: 80, Open: true, Stack: ttlOnly128}},
			family: "Windows", minConf: 1, maxConf: 30,
		},
		{
			name: "windows ports and IIS",
			ports: []PortResult{
				{Port: 80, Open: true, Stack: windowsStack, Banner: "Server: Microsoft-IIS/10.0"},
				{Port: 135, Open: true},
				{Port: 445, Open: true},
				{Port: 3389, Open: true},
			},
			family: "Windows", minConf: 90, maxConf: 95,
		},
		{
			name:   "SMB alone is weak",
			ports:  []PortResult{{Port: 445, Open: true}},
			family: "Windows", maxConf: 20, minConf: 1,
		},
		{
			name:     "product from a probe, not the banner",
			ports:    []PortResult{{Port: 8080, Open: true}},
			products: map[int]string{8080: "MikroTik RouterOS"},
			family:   "RouterOS", inName: "MikroTik", minConf: 80, maxConf: 85,
		},
		{
			name:   "EL release from a package suffix",
			ports:  []PortResult{{Port: 80, Open: true, Banner: "Server: Apache/2.4.57 (Rocky) mod_fcgid/2.3.9 OpenSSL/3.0.7-24.el9"}},
			family: "Linux", inName: "EL9", minConf: 60, maxConf: 70,
		},
		{
			name: "contradicting strong evidence lowers confidence",
			ports: []PortResult{
				{Port: 22, Open: true, Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"},
				{Port: 80, Open: true, Banner: "Server: Microsoft-IIS/10.0"},
			},
			family: "Windows", minConf: 60, maxConf: 75,
		},
	}
	for _, c := range cases {
		g := GuessOS(c.ports, c.products)
		if g == nil {
			t.Errorf("%s: no guess", c.name)
			continue
		}
		if g.Family != c.family || !strings.Contains(g.Name, c.inName) || g.Confidence < c.minConf || g.Confidence > c.maxConf {
			t.Errorf("%s: got %s / %q / %d (evidence %v)", c.name, g.Family, g.Name, g.Confidence, g.Evidence)
		}
		if len(g.Evidence) == 0 {
			t.Errorf("%s: a guess must carry its evidence", c.name)
		}
	}
}

func TestGuessOSWithoutEvidenceIsNil(t *testing.T) {
	ports := []PortResult{
		{Port: 22, Open: true, Banner: "SSH-2.0-OpenSSH_9.6"}, // portable OpenSSH says nothing
		{Port: 3389, Open: false},                             // closed ports never count
	}
	if g := GuessOS(ports, nil); g != nil {
		t.Errorf("got %+v", g)
	}
}

// Many open ports on one host share one stack: they must not each add
// agreement and inflate a TTL-only guess.
func TestGuessOSCountsTheStackOnce(t *testing.T) {
	st := &TCPStack{TTL: 120, WScale: -1}
	var ports []PortResult
	for p := 1000; p < 1050; p++ {
		ports = append(ports, PortResult{Port: p, Open: true, Stack: st})
	}
	if g := GuessOS(ports, nil); g == nil || g.Confidence > 30 {
		t.Errorf("got %+v", g)
	}
}

func TestOSGuessToFinding(t *testing.T) {
	g := &OSGuess{Family: "Linux", Name: "Ubuntu Linux", Confidence: 75, Evidence: []string{"a", "b"}}
	f := g.ToFinding("10.0.0.1")
	if f.Type != "os-detected" || f.Severity != core.SeverityInfo || f.Host != "10.0.0.1" || f.Evidence != "a; b" {
		t.Errorf("finding: %+v", f)
	}
	if err := f.Validate(); err != nil {
		t.Errorf("finding must validate: %v", err)
	}
}

func TestBannerEvidenceSanitizesBanner(t *testing.T) {
	e, ok := bannerEvidence(80, "Server: Apache (Ubuntu)\x1b[2J")
	if !ok || strings.ContainsRune(e.detail, 0x1b) {
		t.Errorf("got %+v", e)
	}
}

func FuzzParseStack(f *testing.F) {
	f.Add(synAckWithOptions(52, true, 65160, linuxSynAckOpts))
	f.Add(synAckWithOptions(116, true, 8192, windowsSynAckOpts))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		r, ok := parseIPv4TCP(pkt)
		if ok && r.open {
			_ = GuessOS([]PortResult{{Port: 1, Open: true, Stack: &r.stack}}, nil)
		}
	})
}

// A banner and the product fingerprinted from it are one observation.
func TestGuessOSDoesNotDoubleCountBannerAndProduct(t *testing.T) {
	ports := []PortResult{{Port: 80, Open: true, Banner: "Server: Microsoft-IIS/10.0"}}
	g := GuessOS(ports, map[int]string{80: "Microsoft IIS"})
	if g == nil || g.Confidence != 85 || len(g.Evidence) != 1 {
		t.Errorf("got %+v", g)
	}
}

func TestGuessOSDistroRelease(t *testing.T) {
	cases := []struct {
		banner   string
		wantName string
	}{
		{"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7", "Debian 11 (bullseye)"},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "Debian 12 (bookworm)"},
		{"SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2", "Debian 10 (buster)"},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2~bpo11+1", "Debian 11 (bullseye)"},
		{"SSH-2.0-OpenSSH_8.4p1 Debian-5", "Debian Linux"},         // no release in the revision
		{"Server: Apache/2.4.56 (Debian)", "Debian Linux"},         // web banners carry no revision
		{"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb99u1", "Debian Linux"}, // unknown release number
		{"SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2", "Raspbian (Raspberry Pi OS) 10 (buster)"},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "Ubuntu Linux"}, // revision names no release
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "Ubuntu Linux"},
		{"Server: nginx/1.18.0 (Ubuntu)", "Ubuntu Linux"},
		{"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.20.04.1", "Ubuntu 20.04 (focal)"},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.22.04.2", "Ubuntu 22.04 (jammy)"},
	}
	for _, tc := range cases {
		g := GuessOS([]PortResult{{Port: 22, Open: true, Banner: tc.banner}}, nil)
		if g == nil {
			t.Errorf("%q: no guess", tc.banner)
			continue
		}
		if g.Name != tc.wantName {
			t.Errorf("%q: name %q, want %q", tc.banner, g.Name, tc.wantName)
		}
		// The release refines the name only; it adds no confidence.
		if g.Confidence != 75 {
			t.Errorf("%q: confidence %d, want 75 (banner weight)", tc.banner, g.Confidence)
		}
	}
}

func TestDebianReleaseFromBanner(t *testing.T) {
	cases := map[string]int{
		"OpenSSH_8.4p1 Debian-5+deb11u7":  11,
		"1:9.2p1-2+deb12u3":               12,
		"OpenSSH_9.2p1 Debian-2~bpo11+1":  11,
		"OpenSSH_8.4p1 Debian-5":          0,
		"OpenSSH_8.4p1 Debian-5+deb42u1":  0,
		"":                                0,
		"OpenSSH_6.0p1 Debian-4+deb7u10":  7,
		"OpenSSH_10.0p1 Debian-7+deb13u1": 13,
	}
	for in, want := range cases {
		if got := DebianReleaseFromBanner(in); got != want {
			t.Errorf("%q: got %d, want %d", in, got, want)
		}
	}
	if DebianCodename(11) != "bullseye" || DebianCodename(99) != "" {
		t.Error("DebianCodename table")
	}
}
