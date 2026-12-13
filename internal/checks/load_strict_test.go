package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const checkHeader = "id: X-1\ninfo:\n  name: x\n  severity: low\n"

func TestParseCheckRejects(t *testing.T) {
	cases := map[string]string{
		"unknown top-level key":                checkHeader + "service:\n  product: x\nservices: {}\n",
		"typo in version key":                  checkHeader + "service:\n  product: x\n  version:\n    lessthan: \"2.0\"\n",
		"affected at wrong level":              checkHeader + "service:\n  product: x\naffected:\n  - fixed: \"1.0\"\n",
		"non-version bound":                    checkHeader + "service:\n  product: x\n  version:\n    lt: latest\n",
		"bound with wildcard":                  checkHeader + "service:\n  product: x\n  version:\n    lt: \"2.*\"\n",
		"empty legacy range":                   checkHeader + "service:\n  product: x\n  version:\n    gte: \"3.0\"\n    lt: \"2.0\"\n",
		"version and affected":                 checkHeader + "service:\n  product: x\n  version:\n    lt: \"2.0\"\n  affected:\n    - fixed: \"2.0\"\n",
		"fixed and last_affected":              checkHeader + "service:\n  product: x\n  affected:\n    - fixed: \"2.0\"\n      last_affected: \"1.9\"\n",
		"empty range entry":                    checkHeader + "service:\n  product: x\n  affected:\n    - {}\n",
		"inverted range":                       checkHeader + "service:\n  product: x\n  affected:\n    - introduced: \"3.0\"\n      fixed: \"2.0\"\n",
		"unknown ecosystem":                    checkHeader + "service:\n  product: x\n  affected:\n    - ecosystem: npm\n      fixed: \"2.0\"\n",
		"distro without ecosystem":             checkHeader + "service:\n  product: x\n  affected:\n    - distro: debian\n      fixed: \"2.0\"\n",
		"openssh lte without suffix":           checkHeader + "service:\n  product: OpenSSH\n  version:\n    lte: \"7.9\"\n",
		"openssh last_affected without suffix": checkHeader + "service:\n  cpe: \"cpe:/a:openbsd:openssh\"\n  affected:\n    - last_affected: \"9.6\"\n",
		"proftpd gt without suffix":            checkHeader + "service:\n  product: ProFTPD\n  version:\n    gt: \"1.3.5\"\n",
		"cpe not a uri":                        checkHeader + "service:\n  cpe: \"openbsd:openssh\"\n",
		"cpe trailing colon":                   checkHeader + "service:\n  cpe: \"cpe:/a:openbsd:\"\n",
		"cpe vendor only":                      checkHeader + "service:\n  cpe: \"cpe:/a:openbsd\"\n",
		"cpe 2.3 inner wildcard":               checkHeader + "service:\n  cpe: \"cpe:2.3:a:*:openssh:*:*:*:*:*:*:*:*\"\n",
		"two documents":                        checkHeader + "service:\n  product: x\n---\n" + checkHeader + "service:\n  product: y\n",
	}
	for name, doc := range cases {
		if _, err := parseCheck([]byte(doc)); err == nil {
			t.Errorf("%s: expected a load error, got none", name)
		}
	}
}

func TestParseCheckAccepts(t *testing.T) {
	cases := map[string]string{
		"openssh lte with suffix":   checkHeader + "service:\n  product: OpenSSH\n  version:\n    lte: \"8.3p1\"\n",
		"openssh lt without suffix": checkHeader + "service:\n  product: OpenSSH\n  version:\n    lt: \"9.8\"\n",
		"affected list":             checkHeader + "service:\n  product: x\n  affected:\n    - fixed: \"1.0\"\n    - introduced: \"2.0\"\n      last_affected: \"2.3\"\n    - introduced: \"3.0\"\n",
		"distro range":              checkHeader + "service:\n  product: x\n  affected:\n    - ecosystem: dpkg\n      distro: \"ubuntu:22.04\"\n      fixed: \"1:8.9p1-3ubuntu0.10\"\n",
	}
	for name, doc := range cases {
		if _, err := parseCheck([]byte(doc)); err != nil {
			t.Errorf("%s: unexpected load error: %v", name, err)
		}
	}
}

func TestParseCheckConvertsCPE23(t *testing.T) {
	c, err := parseCheck([]byte(checkHeader + "service:\n  cpe: \"cpe:2.3:a:OpenBSD:openssh:*:*:*:*:*:*:*:*\"\n"))
	if err != nil {
		t.Fatalf("a CPE 2.3 name with a wildcard tail must convert, got %v", err)
	}
	if c.Service.CPE != "cpe:/a:openbsd:openssh" {
		t.Errorf("expected the 2.2 prefix cpe:/a:openbsd:openssh, got %q", c.Service.CPE)
	}
	if !c.Matches(Observation{CPEs: []string{"cpe:/a:openbsd:openssh:9.6p1"}}) {
		t.Error("the converted CPE must match the fingerprinter's 2.2 CPE")
	}
}

func TestLoadChecksRejectsDuplicateIDs(t *testing.T) {
	doc := checkHeader + "service:\n  product: x\n"
	fsys := fstest.MapFS{
		"c/a.yaml": {Data: []byte(doc)},
		"c/b.yaml": {Data: []byte(doc)},
	}
	_, err := LoadChecksFS(fsys, "c")
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected a duplicate-id error, got %v", err)
	}
}

func TestLoadChecksReportsFileOfStrictError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "typo.yaml")
	if err := os.WriteFile(path, []byte(checkHeader+"service:\n  prodcut: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadChecks(dir)
	if err == nil || !strings.Contains(err.Error(), "typo.yaml") {
		t.Fatalf("expected an error naming the file with the unknown key, got %v", err)
	}
}
