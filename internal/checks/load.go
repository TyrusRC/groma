package checks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TyrusRC/groma/internal/cvss"
	"gopkg.in/yaml.v3"
)

// LoadChecks reads every .yaml/.yml file under dir (recursively) and
// parses it as a Check. A malformed file is a hard error — a check that
// fails to load silently is a check that never runs, which is worse
// than refusing to start.
func LoadChecks(dir string) ([]*Check, error) {
	return LoadChecksFS(os.DirFS(dir), ".")
}

// LoadChecksFS is LoadChecks over any fs.FS, so the bundled checks can be
// parsed straight from an embed.FS with no files on disk (see the root
// checks package). root is the directory within fsys to walk.
func LoadChecksFS(fsys fs.FS, root string) ([]*Check, error) {
	var out []*Check
	idFile := map[string]string{}
	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, readErr := fs.ReadFile(fsys, path)
		if readErr != nil {
			return fmt.Errorf("%s: %w", path, readErr)
		}
		c, loadErr := parseCheck(data)
		if loadErr != nil {
			return fmt.Errorf("%s: %w", path, loadErr)
		}
		// Findings are keyed by check ID; two checks sharing one would
		// collapse into each other in dedup and reporting.
		if prev, dup := idFile[c.ID]; dup {
			return fmt.Errorf("%s: duplicate check id %q (also defined in %s)", path, c.ID, prev)
		}
		idFile[c.ID] = path
		out = append(out, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func parseCheck(data []byte) (*Check, error) {
	var c Check
	dec := yaml.NewDecoder(bytes.NewReader(data))
	// Unknown keys are errors: a typo such as "lessthan:" or "affected:"
	// at the wrong level would otherwise be dropped silently and leave a
	// check matching every version (or none).
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("empty check file")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("a check file must hold exactly one YAML document")
	}
	if err := validateCheck(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

func validateCheck(c *Check) error {
	if c.ID == "" {
		return fmt.Errorf("missing required field: id")
	}
	if c.Info.Name == "" {
		return fmt.Errorf("missing required field: info.name")
	}
	if !c.Info.Severity.IsValid() {
		return fmt.Errorf("invalid or missing info.severity: %q", c.Info.Severity)
	}
	if c.Probe != nil {
		if err := validateProbe(c); err != nil {
			return err
		}
	} else if c.Service.Product == "" && c.Service.CPE == "" {
		return fmt.Errorf("service.product or service.cpe is required (a check with neither can never match)")
	}
	if c.Service.Source != "" && c.Service.Source != SourcePackage {
		return fmt.Errorf("service.source %q is not supported (want %q or empty)", c.Service.Source, SourcePackage)
	}
	if vector := c.Info.Classification.CVSSMetrics; vector != "" {
		if err := cvss.Validate(vector, c.Info.Classification.CVSSScore); err != nil {
			return fmt.Errorf("info.classification: %w", err)
		}
	}
	if c.Service.CPE != "" {
		cpe, err := normalizeCPE(c.Service.CPE)
		if err != nil {
			return err
		}
		c.Service.CPE = cpe
	}
	if c.Service.Version.isSet() && len(c.Service.Affected) > 0 {
		return fmt.Errorf("service.version and service.affected are mutually exclusive — express every range in affected")
	}
	suffixPatch := isSuffixPatchProduct(c.Service)
	if err := validateConstraint(c.Service.Version, suffixPatch); err != nil {
		return fmt.Errorf("service.version: %w", err)
	}
	for i, r := range c.Service.Affected {
		if err := validateRange(r, suffixPatch); err != nil {
			return fmt.Errorf("service.affected[%d]: %w", i, err)
		}
	}
	return nil
}

// versionBoundPattern is the allowlist for a version bound: it must start
// with a digit (so "lt: latest" or "lt: v1" is rejected) and use only the
// characters real version schemes use (epoch ':' and '~' for distro
// package bounds).
var versionBoundPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:_-]*$`)

func validateBound(field, v string) error {
	if v == "" {
		return nil
	}
	if !versionBoundPattern.MatchString(v) || len(v) > 64 {
		return fmt.Errorf("%s: %q is not a version", field, v)
	}
	return nil
}

func validateConstraint(v VersionConstraint, suffixPatch bool) error {
	for _, b := range []struct{ field, value string }{
		{"eq", v.Eq}, {"lt", v.Lt}, {"lte", v.Lte}, {"gt", v.Gt}, {"gte", v.Gte},
	} {
		if err := validateBound(b.field, b.value); err != nil {
			return err
		}
	}
	if suffixPatch {
		for _, b := range []struct{ field, value string }{{"lte", v.Lte}, {"gt", v.Gt}} {
			if err := checkSuffixPatchBound(b.field, b.value); err != nil {
				return err
			}
		}
	}
	lower, upper := v.Gte, v.Lt
	if lower == "" {
		lower = v.Gt
	}
	if upper == "" {
		upper = v.Lte
	}
	if lower != "" && upper != "" && compareVersions(lower, upper) > 0 {
		return fmt.Errorf("empty range: lower bound %q is above upper bound %q", lower, upper)
	}
	return nil
}

func validateRange(r AffectedRange, suffixPatch bool) error {
	if r.Ecosystem != "" && !knownEcosystems[r.Ecosystem] {
		return fmt.Errorf("unknown ecosystem %q (want dpkg, rpm, apk or pacman)", r.Ecosystem)
	}
	if r.Distro != "" && r.Ecosystem == "" {
		return fmt.Errorf("distro %q needs an ecosystem", r.Distro)
	}
	if r.Fixed != "" && r.LastAffected != "" {
		return fmt.Errorf("fixed and last_affected are mutually exclusive")
	}
	if r.Introduced == "" && r.Fixed == "" && r.LastAffected == "" {
		return fmt.Errorf("a range needs at least one of introduced, fixed, last_affected")
	}
	for _, b := range []struct{ field, value string }{
		{"introduced", r.Introduced}, {"fixed", r.Fixed}, {"last_affected", r.LastAffected},
	} {
		if err := validateBound(b.field, b.value); err != nil {
			return err
		}
	}
	if suffixPatch && r.Ecosystem == "" {
		if err := checkSuffixPatchBound("last_affected", r.LastAffected); err != nil {
			return err
		}
	}
	upper := r.Fixed
	if upper == "" {
		upper = r.LastAffected
	}
	if r.Introduced != "" && r.Introduced != "0" && upper != "" {
		c := CompareEcosystemVersions(r.Ecosystem, r.Introduced, upper)
		if c > 0 || (c == 0 && r.Fixed != "") {
			return fmt.Errorf("empty range: introduced %q is not below %q", r.Introduced, upper)
		}
	}
	return nil
}

// suffixPatchProducts release portable/patch builds as a letter suffix on
// the base version (OpenSSH 9.3p1/9.3p2, ProFTPD 1.3.5a..1.3.5e). For
// them an inclusive upper bound without a suffix ("lte: 7.9") silently
// excludes every real release of that version (7.9p1 > 7.9), and an
// exclusive lower bound ("gt: 7.9") silently includes them.
var suffixPatchProducts = map[string]bool{
	"openssh": true,
	"proftpd": true,
}

var suffixPatchCPEs = []string{"cpe:/a:openbsd:openssh", "cpe:/a:proftpd:proftpd"}

func isSuffixPatchProduct(s ServiceMatch) bool {
	if suffixPatchProducts[strings.ToLower(strings.TrimSpace(s.Product))] {
		return true
	}
	for _, cpe := range suffixPatchCPEs {
		if s.CPE != "" && cpeHasPrefix(s.CPE, cpe) {
			return true
		}
	}
	return false
}

func checkSuffixPatchBound(field, v string) error {
	if v == "" {
		return nil
	}
	comps := parseUpstream(v)
	if len(comps) > 0 && len(comps[len(comps)-1].suffix) > 0 {
		return nil // already names a concrete patch release, e.g. "8.3p1"
	}
	return fmt.Errorf("%s %q on a product with letter-suffix patch releases excludes/includes every %sXX release; use the first fixed version (lt/fixed) or name the suffix (e.g. %sp1)", field, v, v, v)
}

// cpe22Pattern is a CPE 2.2 URI prefix: part, then one or more
// colon-separated non-empty components, no trailing colon.
var cpe22Pattern = regexp.MustCompile(`^cpe:/[aoh](:[a-z0-9._\-~%]+)+$`)

// normalizeCPE returns the CPE in the lowercased 2.2 URI form the
// observations carry, converting a 2.3 formatted string ("cpe:2.3:a:
// vendor:product:*:...") by dropping its wildcard tail.
func normalizeCPE(cpe string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(cpe))
	if strings.HasPrefix(c, "cpe:2.3:") {
		parts := strings.Split(strings.TrimPrefix(c, "cpe:2.3:"), ":")
		for len(parts) > 0 && (parts[len(parts)-1] == "*" || parts[len(parts)-1] == "-" || parts[len(parts)-1] == "") {
			parts = parts[:len(parts)-1]
		}
		for _, p := range parts {
			if p == "*" || p == "-" || strings.ContainsAny(p, `\?`) {
				return "", fmt.Errorf("service.cpe %q: a CPE 2.3 name with an inner wildcard or escape can't be expressed as a 2.2 prefix", cpe)
			}
		}
		c = "cpe:/" + strings.Join(parts, ":")
	}
	if !cpe22Pattern.MatchString(c) {
		return "", fmt.Errorf("service.cpe %q is not a CPE 2.2 URI (want e.g. cpe:/a:vendor:product)", cpe)
	}
	if strings.Count(c, ":") < 3 {
		return "", fmt.Errorf("service.cpe %q needs at least a vendor and a product", cpe)
	}
	return c, nil
}
