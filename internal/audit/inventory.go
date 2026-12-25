package audit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TyrusRC/groma/internal/netutil"
)

// The report's format name and version, documented in docs/inventory-format.md.
const (
	InventoryFormat        = "groma-host-inventory"
	InventoryFormatVersion = 1
)

// The script output is the text format limes accepts as an upload, extended
// with rpm and apk sections. The limits on names follow limes too.
const (
	scriptHeader  = "limes-inventory "
	scriptVersion = "1"

	maxInventoryPackages = 20000
	maxInventoryLine     = 4096
	maxNameLen           = 128
	maxVersionLen        = 256
	maxArchLen           = 32
	maxRebootPackages    = 200
)

// Section states. Only SectionOK is compatible with a complete inventory.
const (
	SectionOK        = "ok"
	SectionFailed    = "failed"    // the command exited non-zero
	SectionTruncated = "truncated" // started, never ended
	SectionMalformed = "malformed" // ended, but some lines were rejected
	SectionMissing   = "missing"   // never started
)

// Package managers.
const (
	managerDpkg = "dpkg"
	managerRPM  = "rpm"
	managerApk  = "apk"
)

// inventorySections lists every section the script can print. A host prints
// the first two, one package manager's, and the section that goes with it.
var inventorySections = []string{"os-release", "kernel", managerDpkg, "reboot", managerRPM, "rpm-modules", managerApk}

// Inventory is what one run of the inventory script reported. Field names
// follow limes' host inventory.
type Inventory struct {
	// Complete is true only when the whole script output arrived, every
	// section ended cleanly and the release's own package manager listed at
	// least one package. Anything else must never be read as "clean".
	Complete bool `json:"is_complete"`
	// Problems says, for a person, why Complete is false.
	Problems   []string `json:"problems,omitempty"`
	Distro     string   `json:"distro"`  // os-release ID
	Release    string   `json:"release"` // os-release VERSION_ID
	DistroLike []string `json:"distro_like,omitempty"`
	OSName     string   `json:"os_name"`
	Kernel     string   `json:"kernel"`  // uname -r: the running kernel
	Machine    string   `json:"machine"` // uname -m
	// RebootRequired is nil where the system has no such flag (rpm, apk).
	RebootRequired *bool              `json:"reboot_required"`
	RebootPackages []string           `json:"reboot_packages,omitempty"`
	Sections       []InventorySection `json:"sections"`
	PackageManager string             `json:"package_manager"` // dpkg, rpm or apk
	Packages       []InventoryPackage `json:"packages"`
}

// InventorySection is the state of one part of the script output.
type InventorySection struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// InventoryPackage is one installed package. The same name may appear many
// times (several kernels, several architectures).
type InventoryPackage struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	Vendor        string `json:"vendor,omitempty"` // rpm only
	Module        string `json:"module,omitempty"` // rpm only
}

// rawSection is one section as cut from the script output.
type rawSection struct {
	seen  bool
	ended bool
	exit  string
	body  string
}

// inventoryParser turns script output into an Inventory. The output is
// hostile input: every size is bounded and every kept string is checked and
// copied, so a result never pins the raw output in memory.
type inventoryParser struct {
	inv      Inventory
	rejected int  // lines refused in the current section
	overflow bool // the package limit was reached
}

// parseInventory parses the output of the inventory script.
func parseInventory(out string) *Inventory {
	p := &inventoryParser{inv: Inventory{Packages: []InventoryPackage{}}}
	sections, framing := splitSections(out)
	p.inv.Problems = append(p.inv.Problems, framing...)

	for _, m := range []string{managerDpkg, managerRPM, managerApk} {
		if !sections[m].seen {
			continue
		}
		if p.inv.PackageManager != "" {
			p.problem("more than one package list")
			break
		}
		p.inv.PackageManager = m
	}
	for _, name := range inventorySections {
		raw := sections[name]
		if !raw.seen && !p.required(name) {
			continue
		}
		p.rejected = 0
		if raw.seen {
			p.parseSection(name, raw)
		}
		st := InventorySection{Name: name, Status: SectionOK}
		switch {
		case !raw.seen:
			st.Status = SectionMissing
		case !raw.ended:
			st.Status = SectionTruncated
		case raw.exit != "0":
			st.Status, st.Detail = SectionFailed, "exit status "+raw.exit
		case p.rejected > 0:
			st.Status, st.Detail = SectionMalformed, fmt.Sprintf("%d lines rejected", p.rejected)
		}
		p.inv.Sections = append(p.inv.Sections, st)
		if st.Status != SectionOK {
			p.problem("section " + name + " is " + st.Status)
		}
	}
	if p.overflow {
		p.problem(fmt.Sprintf("more than %d packages; the rest were dropped", maxInventoryPackages))
	}
	p.checkManager()
	p.inv.Complete = len(p.inv.Problems) == 0
	return &p.inv
}

func (p *inventoryParser) problem(s string) { p.inv.Problems = append(p.inv.Problems, s) }

// required reports whether a host with this package manager must print name.
func (p *inventoryParser) required(name string) bool {
	switch name {
	case "os-release", "kernel":
		return true
	case "reboot":
		return p.inv.PackageManager == managerDpkg
	case "rpm-modules":
		return p.inv.PackageManager == managerRPM
	}
	return false
}

// checkManager requires packages from the manager the release uses, so a
// stray second database cannot make a host without its real package list
// look complete.
func (p *inventoryParser) checkManager() {
	switch want := p.releaseManager(); {
	case len(p.inv.Packages) == 0:
		p.problem("no packages listed")
	case want != "" && want != p.inv.PackageManager:
		p.problem("no " + want + " packages listed")
	}
}

// releaseManager is the package manager a release is built on, "" if unknown.
func (p *inventoryParser) releaseManager() string {
	for _, id := range append([]string{p.inv.Distro}, p.inv.DistroLike...) {
		switch id {
		case "debian", "ubuntu":
			return managerDpkg
		case "rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn", "sles", "suse":
			return managerRPM
		case "alpine":
			return managerApk
		}
		if strings.HasPrefix(id, "opensuse") {
			return managerRPM
		}
	}
	return ""
}

// splitSections cuts the output at its markers. Text before the header (a
// login shell's own output) is ignored; anything unexpected after it is a
// problem.
func splitSections(out string) (map[string]rawSection, []string) {
	var problems []string
	sections := make(map[string]rawSection, len(inventorySections))
	header, ok := "", false
	rest := out
	for rest != "" && !ok {
		header, rest, _ = strings.Cut(rest, "\n")
		header, ok = strings.CutPrefix(header, scriptHeader)
	}
	if !ok {
		return sections, []string{"the output is not from the groma inventory script"}
	}
	if header != scriptVersion {
		return sections, []string{fmt.Sprintf("the host runs another version of the inventory script (want %s)", scriptVersion)}
	}

	done, stray := false, false
	for rest != "" && !done {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		name, begin := strings.CutPrefix(line, "== begin ")
		switch {
		case line == "":
		case line == "== done":
			done = true
		case begin && slices.Contains(inventorySections, name) && !sections[name].seen:
			raw := rawSection{seen: true}
			raw.body, raw.exit, rest, raw.ended = cutSection(rest, name)
			sections[name] = raw
		default:
			stray = true
		}
	}
	if stray {
		problems = append(problems, "unexpected text between sections")
	}
	if !done {
		problems = append(problems, "the output stops before the end marker")
	}
	return sections, problems
}

// cutSection returns the body of the section that starts at s. Without an end
// marker the section is everything left, minus its last, possibly half, line.
func cutSection(s, name string) (body, exit, rest string, ended bool) {
	marker := "\n== end " + name + " "
	i := strings.Index(s, marker)
	if i < 0 {
		return s[:strings.LastIndexByte(s, '\n')+1], "", "", false
	}
	exit, rest, ok := strings.Cut(s[i+len(marker):], "\n")
	if n, err := strconv.ParseUint(exit, 10, 8); !ok || err != nil || strconv.FormatUint(n, 10) != exit {
		return s[:i], "", rest, false
	}
	return s[:i], strings.Clone(exit), rest, true
}

func (p *inventoryParser) parseSection(name string, raw rawSection) {
	switch name {
	case "os-release":
		p.parseOS(raw.body)
	case "kernel":
		p.parseKernel(raw.body)
	case managerDpkg:
		p.parseDpkg(raw.body)
	case managerRPM:
		p.parseRPM(raw.body)
	case "rpm-modules":
		p.parseModules(raw.body)
	case managerApk:
		p.parseApk(raw.body, raw.ended)
	case "reboot":
		p.parseReboot(raw.body)
	}
}

// eachLine calls fn for every non-empty line; an oversized line is rejected.
func (p *inventoryParser) eachLine(body string, fn func(line string)) {
	for body != "" {
		var line string
		line, body, _ = strings.Cut(body, "\n")
		switch {
		case line == "":
		case len(line) > maxInventoryLine:
			p.rejected++
		default:
			fn(line)
		}
	}
}

func (p *inventoryParser) parseOS(body string) {
	inv := &p.inv
	p.eachLine(body, func(line string) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			inv.Distro = sanitizeOSReleaseValue(value)
		case "VERSION_ID":
			inv.Release = sanitizeOSReleaseValue(value)
		case "PRETTY_NAME":
			inv.OSName = netutil.SanitizeText(value, 100)
		case "ID_LIKE":
			inv.DistroLike = nil
			for _, id := range strings.Fields(value) {
				if id = sanitizeOSReleaseValue(id); id != "" && len(inv.DistroLike) < 8 {
					inv.DistroLike = append(inv.DistroLike, id)
				}
			}
		}
	})
	if inv.Distro == "" {
		p.rejected++
	}
}

func (p *inventoryParser) parseKernel(body string) {
	var vals []string
	p.eachLine(body, func(line string) {
		if !isName(line, maxNameLen) || len(vals) == 2 {
			p.rejected++
			return
		}
		vals = append(vals, strings.Clone(line))
	})
	if len(vals) != 2 || len(vals[1]) > maxArchLen {
		p.rejected++
		return
	}
	p.inv.Kernel, p.inv.Machine = vals[0], vals[1]
}

func (p *inventoryParser) parseDpkg(body string) {
	p.eachLine(body, func(line string) {
		f := strings.Split(line, "\t")
		if len(f) != 6 || len(f[0]) < 2 {
			p.rejected++
			return
		}
		// The second letter is the state on disk. Not-installed and
		// config-files-only packages have no files; every other state (held
		// packages, "hi", included) does.
		if f[0][1] == 'n' || f[0][1] == 'c' {
			return
		}
		// Old dpkg versions leave the source empty when it is the package itself.
		if f[4] == "" {
			f[4] = f[1]
		}
		if f[5] == "" {
			f[5] = f[2]
		}
		p.add(InventoryPackage{Name: f[1], Version: f[2], Arch: f[3], Source: f[4], SourceVersion: f[5]})
	})
}

func (p *inventoryParser) parseRPM(body string) {
	p.eachLine(body, func(line string) {
		f := strings.Split(line, "\t")
		if len(f) != 7 {
			p.rejected++
			return
		}
		if f[0] == "gpg-pubkey" {
			return // an imported signing key, not software
		}
		if f[2] == "" || f[3] == "" {
			p.rejected++
			return
		}
		pkg := InventoryPackage{
			Name: f[0], Version: rpmVersion(f[1], f[2], f[3]),
			Arch: rpmValue(f[4]), Vendor: netutil.SanitizeText(rpmValue(f[6]), 128),
		}
		if src := rpmValue(f[5]); src != "" {
			var ok bool
			if pkg.Source, pkg.SourceVersion, ok = splitSourceRPM(src); !ok {
				p.rejected++
				return
			}
		}
		p.add(pkg)
	})
}

// parseModules adds the module label to the rpm packages already parsed.
func (p *inventoryParser) parseModules(body string) {
	type key struct{ name, version, arch string }
	labels := map[key]string{}
	p.eachLine(body, func(line string) {
		if line == "unsupported" {
			return // this rpm predates modules
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			p.rejected++
			return
		}
		label := rpmValue(f[5])
		if label == "" {
			return
		}
		if !isVersion(label) || len(labels) >= maxInventoryPackages {
			p.rejected++
			return
		}
		labels[key{f[0], rpmVersion(f[1], f[2], f[3]), rpmValue(f[4])}] = label
	})
	for i := range p.inv.Packages {
		pkg := &p.inv.Packages[i]
		pkg.Module = strings.Clone(labels[key{pkg.Name, pkg.Version, pkg.Arch}])
	}
}

// parseApk reads the P/V/A/o lines of apk's installed database, one stanza
// per package, separated by blank lines.
func (p *inventoryParser) parseApk(body string, ended bool) {
	pkg := InventoryPackage{}
	started := false
	flush := func() {
		if started {
			if pkg.Source != "" {
				pkg.SourceVersion = pkg.Version // subpackages share their origin's version
			}
			p.add(pkg)
		}
		pkg, started = InventoryPackage{}, false
	}
	for body != "" {
		var line string
		line, body, _ = strings.Cut(body, "\n")
		if line == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || len(line) > maxInventoryLine {
			p.rejected++
			continue
		}
		started = true
		switch key {
		case "P":
			pkg.Name = value
		case "V":
			pkg.Version = value
		case "A":
			pkg.Arch = value
		case "o":
			pkg.Source = value
		default:
			p.rejected++
		}
	}
	if ended {
		flush() // a cut-off stanza may lack fields, so it is dropped
	}
}

func (p *inventoryParser) parseReboot(body string) {
	first := true
	p.eachLine(body, func(line string) {
		if first {
			first = false
			switch line {
			case "yes", "no":
				v := line == "yes"
				p.inv.RebootRequired = &v
			default:
				p.rejected++
			}
			return
		}
		if !isName(line, maxNameLen) || len(p.inv.RebootPackages) >= maxRebootPackages {
			p.rejected++
			return
		}
		if !slices.Contains(p.inv.RebootPackages, line) {
			p.inv.RebootPackages = append(p.inv.RebootPackages, strings.Clone(line))
		}
	})
	if first {
		p.rejected++
	}
}

// add keeps pkg if every field has the expected form.
func (p *inventoryParser) add(pkg InventoryPackage) {
	ok := isName(pkg.Name, maxNameLen) && isVersion(pkg.Version) &&
		(pkg.Arch == "" || isName(pkg.Arch, maxArchLen)) &&
		(pkg.Source == "" || isName(pkg.Source, maxNameLen)) &&
		(pkg.SourceVersion == "" || isVersion(pkg.SourceVersion))
	if !ok {
		p.rejected++
		return
	}
	if len(p.inv.Packages) >= maxInventoryPackages {
		p.overflow = true
		return
	}
	pkg.Name, pkg.Version = strings.Clone(pkg.Name), strings.Clone(pkg.Version)
	pkg.Arch = strings.Clone(pkg.Arch)
	pkg.Source, pkg.SourceVersion = strings.Clone(pkg.Source), strings.Clone(pkg.SourceVersion)
	p.inv.Packages = append(p.inv.Packages, pkg)
}

// isName reports whether s can be a package name, architecture or kernel
// release.
func isName(s string, maxLen int) bool { return isWord(s, maxLen, "+-._~") }

// isVersion reports whether s can be a dpkg, rpm or apk version, or an rpm
// module label.
func isVersion(s string) bool { return isWord(s, maxVersionLen, "+-._~^:") }

func isWord(s string, maxLen int, punctuation string) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && strings.IndexByte(punctuation, c) < 0 {
			return false
		}
	}
	return true
}

// rpmValue maps rpm's "(none)" to "".
func rpmValue(s string) string {
	if s == "(none)" {
		return ""
	}
	return s
}

// rpmVersion is [epoch:]version-release, the form rpm compares.
func rpmVersion(epoch, version, release string) string {
	if epoch = rpmValue(epoch); epoch != "" {
		epoch += ":"
	}
	return epoch + version + "-" + release
}

// splitSourceRPM splits "openssl-3.0.7-24.el9.src.rpm" into its name and
// version-release. A source rpm's file name carries no epoch.
func splitSourceRPM(s string) (name, version string, ok bool) {
	s, ok = strings.CutSuffix(s, ".rpm")
	if !ok {
		return "", "", false
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".src"), ".nosrc")
	rel := strings.LastIndexByte(s, '-')
	if rel <= 0 {
		return "", "", false
	}
	ver := strings.LastIndexByte(s[:rel], '-')
	if ver <= 0 {
		return "", "", false
	}
	return s[:ver], s[ver+1:], true
}
