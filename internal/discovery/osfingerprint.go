package discovery

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/netutil"
)

// OS fingerprinting here is best-effort and deliberately modest. It combines
// two kinds of evidence:
//
//   - passive TCP/IP stack features of a SYN+ACK (initial-TTL bucket, TCP
//     option layout, window, DF), only available from the raw-socket SYN
//     scanner;
//   - what services say about their platform (an "Ubuntu" OpenSSH banner,
//     IIS, a Windows-only port such as MS-RPC 135).
//
// It is not nmap -O: there is no active probe battery, so it cannot name a
// kernel version, and a middlebox (load balancer, NAT, proxy) rewrites the
// very features it reads. Confidence is a heuristic score (0-100), not a
// probability, and stays low when only a TTL is known.

// TCP option kinds.
const (
	tcpOptEOL       = 0
	tcpOptNOP       = 1
	tcpOptMSS       = 2
	tcpOptWScale    = 3
	tcpOptSACKPerm  = 4
	tcpOptTimestamp = 8
)

// TCPStack is the set of passive IP/TCP features read from one SYN+ACK.
type TCPStack struct {
	TTL    uint8  // as received (initial TTL minus hops)
	DF     bool   // IP don't-fragment bit
	Window uint16 // advertised receive window
	// Options is the option layout in wire order, p0f-style: M=MSS,
	// N=NOP, W=window scale, S=SACK permitted, T=timestamps, E=end of list,
	// ?=other.
	Options    string
	MSS        uint16
	WScale     int // -1 when absent
	SACK       bool
	Timestamps bool
}

// InitialTTL is the smallest common initial TTL (32, 64, 128, 255) that
// the received TTL fits under: the sender's likely starting value.
func (s TCPStack) InitialTTL() int {
	for _, b := range []int{32, 64, 128, 255} {
		if int(s.TTL) <= b {
			return b
		}
	}
	return 255
}

// parseStack reads the stack features of a TCP segment t (header and
// options) received with the given IP TTL and DF bit. Malformed options end
// the walk; what was read so far is kept.
func parseStack(ttl uint8, df bool, t []byte) TCPStack {
	st := TCPStack{TTL: ttl, DF: df, WScale: -1}
	if len(t) < 20 {
		return st
	}
	st.Window = binary.BigEndian.Uint16(t[14:])
	doff := int(t[12]>>4) * 4
	if doff <= 20 || doff > len(t) {
		return st
	}
	opts := t[20:doff]
	var layout []string
	for i := 0; i < len(opts); {
		kind := opts[i]
		switch kind {
		case tcpOptEOL:
			layout = append(layout, "E")
			i = len(opts)
			continue
		case tcpOptNOP:
			layout = append(layout, "N")
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			break
		}
		body := opts[i+2 : i+l]
		switch {
		case kind == tcpOptMSS && l == 4:
			layout = append(layout, "M")
			st.MSS = binary.BigEndian.Uint16(body)
		case kind == tcpOptWScale && l == 3:
			layout = append(layout, "W")
			st.WScale = int(body[0])
		case kind == tcpOptSACKPerm && l == 2:
			layout = append(layout, "S")
			st.SACK = true
		case kind == tcpOptTimestamp && l == 10:
			layout = append(layout, "T")
			st.Timestamps = true
		default:
			layout = append(layout, "?")
		}
		i += l
	}
	st.Options = strings.Join(layout, ",")
	return st
}

// OSGuess is a host's best-effort operating-system identification.
type OSGuess struct {
	Family     string   // "Linux", "Windows", "FreeBSD", "RouterOS", "Unix-like", ...
	Name       string   // most specific name the evidence supports ("Ubuntu Linux")
	Confidence int      // 0-100 heuristic score, not a probability
	Evidence   []string // what was observed, strongest first
}

// ToFinding renders the guess as an informational finding of type
// "os-detected".
func (g *OSGuess) ToFinding(host string) *core.Finding {
	f := core.NewFinding("os-detected", core.SeverityInfo)
	f.Tool = "groma"
	f.Host = host
	f.Title = fmt.Sprintf("OS guess: %s (confidence %d/100)", g.Name, g.Confidence)
	f.Description = "Best-effort operating-system identification from passive TCP/IP stack features " +
		"(SYN scan only) and service banners. The confidence is a heuristic score, not a probability; " +
		"a load balancer, NAT or proxy in the path can make it describe that device instead of the host."
	f.Evidence = strings.Join(g.Evidence, "; ")
	return f
}

// osEvidence is one observation pointing at an OS family.
type osEvidence struct {
	family string
	name   string // optional, more specific than family
	weight int    // how much this alone supports the family (0-100)
	detail string
}

// osFamilyParent groups specific families under the broader family a weak
// signal (a TTL) can only narrow down to, so they support rather than
// contradict each other.
var osFamilyParent = map[string]string{
	"Linux":      "Unix-like",
	"FreeBSD":    "Unix-like",
	"OpenBSD":    "Unix-like",
	"NetBSD":     "Unix-like",
	"macOS":      "Unix-like",
	"RouterOS":   "Network device",
	"Cisco IOS":  "Network device",
	"Huawei VRP": "Network device",
}

func osCompatible(a, b string) bool {
	return a == b || osFamilyParent[a] == b || osFamilyParent[b] == a
}

const (
	osAgreementBonus  = 8  // per additional agreeing observation
	osConflictPenalty = 15 // per strongly contradicting family
	osConflictWeight  = 40 // evidence weaker than this is not a contradiction
	osMaxConfidence   = 95 // never certain: every signal here can be spoofed or rewritten
	osMinConfidence   = 5
)

// stackSignature is a SYN+ACK layout characteristic of one OS family
// (after p0f's SYN+ACK signatures). Options must match exactly.
type stackSignature struct {
	family, name string
	initialTTL   int
	options      string
	weight       int
}

// stackSignatures is intentionally small: only layouts that are both
// common and distinctive. Anything else falls back to the TTL alone.
var stackSignatures = []stackSignature{
	{"Linux", "Linux", 64, "M,S,T,N,W", 55},
	{"Linux", "Linux", 64, "M,N,N,S,N,W", 50},
	{"Windows", "Windows", 128, "M,N,W,N,N,S", 60},
	{"Windows", "Windows", 128, "M,N,W,S,T", 55},
	{"Windows", "Windows", 128, "M,N,W,N,N,T,S", 50},
	{"FreeBSD", "FreeBSD", 64, "M,N,W,S,T", 45},
	{"macOS", "macOS", 64, "M,N,W,N,N,T,S,E", 50},
	{"OpenBSD", "OpenBSD", 64, "M,N,N,S,N,W,N,N,T", 50},
}

// ttlOnly is what an initial TTL alone suggests. Weights stay low: TTLs
// are configurable and shared across families.
var ttlOnly = map[int]osEvidence{
	64:  {family: "Unix-like", name: "Linux/BSD/macOS (Unix-like)", weight: 25},
	128: {family: "Windows", name: "Windows", weight: 30},
	255: {family: "Network device", name: "Network device or Solaris/AIX", weight: 20},
}

func stackEvidence(port int, st TCPStack) (osEvidence, bool) {
	init := st.InitialTTL()
	desc := fmt.Sprintf("SYN-ACK on port %d: TTL %d (initial %d), window %d, options [%s]", port, st.TTL, init, st.Window, st.Options)
	if st.DF {
		desc += ", DF"
	}
	for _, sig := range stackSignatures {
		if sig.initialTTL == init && sig.options == st.Options {
			return osEvidence{family: sig.family, name: sig.name, weight: sig.weight, detail: desc + " -> " + sig.name + " stack"}, true
		}
	}
	if e, ok := ttlOnly[init]; ok {
		e.detail = desc + " -> TTL only: " + e.name
		return e, true
	}
	return osEvidence{}, false
}

// osBannerHint maps text in a service banner, or an identified product
// name (data/services.yaml), to a platform. name may use $1 for the first
// capture group.
type osBannerHint struct {
	re     *regexp.Regexp
	family string
	name   string
	weight int
}

var osBannerHints = []osBannerHint{
	{regexp.MustCompile(`OpenSSH_for_Windows`), "Windows", "Windows", 85},
	{regexp.MustCompile(`(?i)Microsoft[- ]IIS`), "Windows", "Windows (IIS)", 85},
	{regexp.MustCompile(`(?i)Microsoft FTP Service|Microsoft ESMTP MAIL|Microsoft Exchange`), "Windows", "Windows", 85},
	{regexp.MustCompile(`Bitvise SSH Server`), "Windows", "Windows", 85},
	{regexp.MustCompile(`(?i)Microsoft[- ]HTTPAPI`), "Windows", "Windows", 75},
	{regexp.MustCompile(`(?i)\((?:Win32|Win64)\)`), "Windows", "Windows", 65},
	{regexp.MustCompile(`(?i)X-Powered-By:\s*ASP\.NET|^ASP\.NET$`), "Windows", "Windows", 55},
	{regexp.MustCompile(`(?i)\bDocker/[\d.]+ \(windows\)`), "Windows", "Windows", 50},
	{regexp.MustCompile(`(?i)\bServ-U\b`), "Windows", "Windows", 50},
	{regexp.MustCompile(`(?i)\bUbuntu\b`), "Linux", "Ubuntu Linux", 75},
	{regexp.MustCompile(`(?i)\bRaspbian\b`), "Linux", "Raspbian (Raspberry Pi OS)", 75},
	{regexp.MustCompile(`(?i)\bDebian\b`), "Linux", "Debian Linux", 75},
	{regexp.MustCompile(`(?i)\bCentOS\b`), "Linux", "CentOS Linux", 70},
	{regexp.MustCompile(`(?i)\bAlmaLinux\b`), "Linux", "AlmaLinux", 70},
	{regexp.MustCompile(`(?i)\bRocky Linux\b`), "Linux", "Rocky Linux", 70},
	{regexp.MustCompile(`(?i)\bRed Hat\b|\bRHEL\b`), "Linux", "Red Hat Enterprise Linux", 70},
	{regexp.MustCompile(`(?i)\bFedora\b`), "Linux", "Fedora Linux", 70},
	{regexp.MustCompile(`(?i)\bSUSE\b`), "Linux", "SUSE Linux", 65},
	{regexp.MustCompile(`\.el([5-9]|1[0-9])\b`), "Linux", "RHEL-family Linux (EL$1)", 65},
	{regexp.MustCompile(`(?i)\bDocker/[\d.]+ \(linux\)`), "Linux", "Linux", 50},
	{regexp.MustCompile(`(?i)\bFreeBSD\b`), "FreeBSD", "FreeBSD", 75},
	{regexp.MustCompile(`(?i)\bOpenBSD\b`), "OpenBSD", "OpenBSD", 70},
	{regexp.MustCompile(`(?i)\bNetBSD\b`), "NetBSD", "NetBSD", 70},
	{regexp.MustCompile(`(?i)\bDarwin\b|\bmacOS\b|Mac OS X`), "macOS", "macOS", 60},
	{regexp.MustCompile(`(?i)\bMikroTik\b|^SSH-[\d.]+-ROSSSH`), "RouterOS", "MikroTik RouterOS", 85},
	{regexp.MustCompile(`^SSH-[\d.]+-Cisco-|^Cisco SSH$`), "Cisco IOS", "Cisco IOS", 70},
	{regexp.MustCompile(`^User Access Verification\b`), "Cisco IOS", "Cisco IOS", 50},
	{regexp.MustCompile(`^SSH-[\d.]+-HUAWEI-|^Warning: Telnet is not a secure protocol|^Huawei VRP`), "Huawei VRP", "Huawei VRP", 70},
}

// osPortHints are ports whose being open says something about the platform.
// They are weak alone (Samba serves 445, xrdp serves 3389) but add up.
var osPortHints = map[int]osEvidence{
	135:  {family: "Windows", name: "Windows", weight: 45, detail: "MS-RPC endpoint mapper (135/tcp) open"},
	3389: {family: "Windows", name: "Windows", weight: 40, detail: "RDP (3389/tcp) open"},
	5985: {family: "Windows", name: "Windows", weight: 40, detail: "WinRM over HTTP (5985/tcp) open"},
	5986: {family: "Windows", name: "Windows", weight: 40, detail: "WinRM over HTTPS (5986/tcp) open"},
	445:  {family: "Windows", name: "Windows", weight: 20, detail: "SMB (445/tcp) open (also served by Samba)"},
}

// GuessOS combines the stack features and service evidence of one host's
// open ports into a single guess, or nil when nothing points anywhere.
// products maps port -> identified product name (from banners or probes),
// for evidence that did not end up in the port's banner.
func GuessOS(ports []PortResult, products map[int]string) *OSGuess {
	var ev []osEvidence
	seen := map[string]bool{}
	add := func(e osEvidence) {
		if seen[e.detail] {
			return
		}
		seen[e.detail] = true
		ev = append(ev, e)
	}

	stackUsed := false
	for _, r := range ports {
		if !r.Open {
			continue
		}
		// One SYN-ACK is enough: every port of a host shares its stack, and
		// counting each as independent agreement would inflate confidence.
		if r.Stack != nil && !stackUsed {
			if e, ok := stackEvidence(r.Port, *r.Stack); ok {
				add(e)
				stackUsed = true
			}
		}
		if e, ok := osPortHints[r.Port]; ok {
			add(e)
		}
		// The banner and the product identified from it describe the same
		// service: one observation, not two agreeing ones.
		for _, text := range []string{r.Banner, products[r.Port]} {
			if e, ok := bannerEvidence(r.Port, text); ok {
				add(e)
				break
			}
		}
	}
	return combineOSEvidence(ev)
}

// bannerEvidence returns the first OS hint text matches.
func bannerEvidence(port int, text string) (osEvidence, bool) {
	if text == "" {
		return osEvidence{}, false
	}
	for _, h := range osBannerHints {
		m := h.re.FindStringSubmatchIndex(text)
		if m == nil {
			continue
		}
		name := refineDistroRelease(string(h.re.ExpandString(nil, h.name, text, m)), text)
		shown := netutil.SanitizeText(text, 80)
		return osEvidence{
			family: h.family,
			name:   name,
			weight: h.weight,
			detail: fmt.Sprintf("port %d: %q -> %s", port, shown, name),
		}, true
	}
	return osEvidence{}, false
}

// combineOSEvidence scores every family the evidence names: the strongest
// observation for it, plus a bonus per further compatible observation,
// minus a penalty per strongly contradicting family; capped below certainty.
func combineOSEvidence(ev []osEvidence) *OSGuess {
	if len(ev) == 0 {
		return nil
	}
	families := []string{}
	known := map[string]bool{}
	for _, e := range ev {
		if !known[e.family] {
			known[e.family] = true
			families = append(families, e.family)
		}
	}

	bestFamily, bestScore := "", -1
	for _, fam := range families {
		top, support := 0, 0
		for _, e := range ev {
			switch {
			case e.family == fam:
				if e.weight > top {
					if top > 0 {
						support++
					}
					top = e.weight
				} else {
					support++
				}
			case osFamilyParent[fam] == e.family:
				support++ // a TTL-only "Unix-like" backs a specific Unix family
			}
		}
		score := top + osAgreementBonus*support
		if score > bestScore || (score == bestScore && fam < bestFamily) {
			bestFamily, bestScore = fam, score
		}
	}

	conflicts := map[string]bool{}
	for _, e := range ev {
		if e.weight >= osConflictWeight && !osCompatible(e.family, bestFamily) {
			conflicts[e.family] = true
		}
	}
	confidence := bestScore - osConflictPenalty*min(len(conflicts), 2)
	confidence = max(osMinConfidence, min(osMaxConfidence, confidence))

	// The name comes from the strongest named evidence in the family; a
	// parent family's generic name never overrides a specific one.
	name, nameWeight := bestFamily, -1
	for _, e := range ev {
		if e.family == bestFamily && e.name != "" && e.weight > nameWeight {
			name, nameWeight = e.name, e.weight
		}
	}

	sorted := append([]osEvidence(nil), ev...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].weight > sorted[j].weight })
	g := &OSGuess{Family: bestFamily, Name: name, Confidence: confidence}
	for _, e := range sorted {
		d := e.detail
		if !osCompatible(e.family, bestFamily) {
			d += " (contradicts the guess)"
		}
		g.Evidence = append(g.Evidence, d)
	}
	return g
}

// debianCodenames maps a Debian major release to its codename.
var debianCodenames = map[int]string{
	7: "wheezy", 8: "jessie", 9: "stretch", 10: "buster",
	11: "bullseye", 12: "bookworm", 13: "trixie", 14: "forky",
}

// ubuntuCodenames maps an Ubuntu release version to its codename.
var ubuntuCodenames = map[string]string{
	"14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "18.10": "cosmic",
	"19.04": "disco", "19.10": "eoan", "20.04": "focal", "20.10": "groovy",
	"21.04": "hirsute", "21.10": "impish", "22.04": "jammy", "22.10": "kinetic",
	"23.04": "lunar", "23.10": "mantic", "24.04": "noble", "24.10": "oracular",
	"25.04": "plucky", "25.10": "questing",
}

// DebianCodename returns the codename of Debian major release n
// ("bullseye" for 11), or "" if unknown.
func DebianCodename(n int) string { return debianCodenames[n] }

var (
	// A Debian security or point-release upload of a package carries
	// "+debNNuM" ("1:8.4p1-5+deb11u7"); a backport carries "~bpoNN+M".
	// Both name the release the package was built for.
	debianReleaseRe = regexp.MustCompile(`(?i)(?:\+deb(\d{1,2})u\d+|~bpo(\d{1,2})\+\d+)`)
	// An Ubuntu revision names its release only in the
	// "ubuntu0.22.04.1" form used for updates of a version shared by
	// several releases; "3ubuntu0.10" does not.
	ubuntuReleaseRe = regexp.MustCompile(`(?i)ubuntu\d+\.(\d{2}\.(?:04|10))\.\d+`)
)

// DebianReleaseFromBanner returns the Debian major release a banner's
// package revision was built for (11 for "Debian-5+deb11u7"), or 0.
func DebianReleaseFromBanner(banner string) int {
	m := debianReleaseRe.FindStringSubmatch(banner)
	if m == nil {
		return 0
	}
	digits := m[1]
	if digits == "" {
		digits = m[2]
	}
	n := 0
	for _, c := range digits {
		n = n*10 + int(c-'0')
	}
	if debianCodenames[n] == "" {
		return 0
	}
	return n
}

// UbuntuReleaseFromBanner returns the Ubuntu release ("22.04") a
// banner's package revision names, or "" when the revision does not
// name one unambiguously (the common "3ubuntu0.10" form does not).
func UbuntuReleaseFromBanner(banner string) string {
	m := ubuntuReleaseRe.FindStringSubmatch(banner)
	if m == nil || ubuntuCodenames[m[1]] == "" {
		return ""
	}
	return m[1]
}

// refineDistroRelease adds the release to a Debian/Raspbian/Ubuntu OS
// name when the banner's package revision states it. Confidence is not
// raised: the revision says which release the package was built for,
// which is the host's release in all but contrived setups, but it adds
// no evidence that the family is right.
func refineDistroRelease(name, banner string) string {
	switch {
	case strings.HasPrefix(name, "Ubuntu"):
		if v := UbuntuReleaseFromBanner(banner); v != "" {
			return fmt.Sprintf("Ubuntu %s (%s)", v, ubuntuCodenames[v])
		}
	case strings.HasPrefix(name, "Debian"), strings.HasPrefix(name, "Raspbian"):
		if n := DebianReleaseFromBanner(banner); n != 0 {
			base := "Debian"
			if strings.HasPrefix(name, "Raspbian") {
				base = "Raspbian (Raspberry Pi OS)"
			}
			return fmt.Sprintf("%s %d (%s)", base, n, debianCodenames[n])
		}
	}
	return name
}

// UbuntuCodename returns the codename of Ubuntu release v ("jammy" for
// "22.04"), or "" if unknown.
func UbuntuCodename(v string) string { return ubuntuCodenames[v] }
