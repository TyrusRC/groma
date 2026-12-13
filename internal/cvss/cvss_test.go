package cvss

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// Published base scores. v4.0 values are from the FIRST CVSS v4.0
// specification/calculator examples and from NVD/CNA records whose vector
// and score appear together; v3.x and v2.0 values from NVD records.
var publishedScores = []struct {
	name     string
	vector   string
	version  string
	base     float64
	severity string
}{
	// v4.0
	{"v4 FIRST full system impact, no subsequent", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", V40, 9.3, SeverityCritical},
	{"v4 FIRST full impact", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", V40, 10.0, SeverityCritical},
	{"v4 FIRST no impact", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", V40, 0.0, SeverityNone},
	{"v4 FIRST subsequent-only impact", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H", V40, 7.9, SeverityHigh},
	{"v4 low-privilege network RCE (NVD, e.g. CNA scores)", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", V40, 8.7, SeverityHigh},
	{"v4 unauthenticated DoS (NVD)", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", V40, 8.7, SeverityHigh},
	{"v4 local privilege escalation (NVD)", "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", V40, 8.5, SeverityHigh},
	{"v4 stored XSS (NVD)", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", V40, 5.1, SeverityMedium},
	{"v4 reflected XSS (NVD)", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", V40, 5.3, SeverityMedium},
	{"v4 network information disclosure (NVD)", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", V40, 6.9, SeverityMedium},
	{"v4 physical minimal", "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", V40, 1.0, SeverityLow},

	// v3.1 / v3.0 parity on the same metrics
	{"v3.1 network RCE (CVE-2021-41773 class)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", V31, 9.8, SeverityCritical},
	{"v3.0 network RCE", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", V30, 9.8, SeverityCritical},
	{"v3.1 Log4Shell CVE-2021-44228", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", V31, 10.0, SeverityCritical},
	{"v3.1 regreSSHion CVE-2024-6387", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", V31, 8.1, SeverityHigh},
	{"v3.1 DoS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", V31, 7.5, SeverityHigh},
	{"v3.1 reflected XSS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", V31, 6.1, SeverityMedium},
	{"v3.1 no impact", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", V31, 0.0, SeverityNone},

	// v2.0 (no Critical band: 10.0 is High)
	{"v2 partial CIA", "AV:N/AC:L/Au:N/C:P/I:P/A:P", V2, 7.5, SeverityHigh},
	{"v2 complete CIA", "AV:N/AC:L/Au:N/C:C/I:C/A:C", V2, 10.0, SeverityHigh},
	{"v2 XSS", "AV:N/AC:M/Au:N/C:N/I:P/A:N", V2, 4.3, SeverityMedium},
	{"v2 low", "AV:N/AC:H/Au:N/C:P/I:N/A:N", V2, 2.6, SeverityLow},
	{"v2 legacy parenthesised NVD form", "(AV:N/AC:L/Au:N/C:P/I:P/A:P)", V2, 7.5, SeverityHigh},
	{"v2 with CVSS:2.0 prefix", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", V2, 7.5, SeverityHigh},
}

func TestParsePublishedScores(t *testing.T) {
	for _, tc := range publishedScores {
		t.Run(tc.name, func(t *testing.T) {
			info, err := Parse(tc.vector)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.vector, err)
			}
			if info.Version != tc.version {
				t.Errorf("version = %q, want %q", info.Version, tc.version)
			}
			if info.Base != tc.base {
				t.Errorf("base = %v, want published %v", info.Base, tc.base)
			}
			if info.Severity != tc.severity {
				t.Errorf("severity = %q, want %q", info.Severity, tc.severity)
			}
			if info.Threat != nil {
				t.Errorf("a vector without E must have no threat score, got %v", *info.Threat)
			}
			if err := Validate(tc.vector, tc.base); err != nil {
				t.Errorf("Validate with the published score: %v", err)
			}
		})
	}
}

func TestParseNormalisesV2AndKeepsMetrics(t *testing.T) {
	info, err := Parse("  (AV:N/AC:L/Au:N/C:P/I:P/A:P)  ")
	if err != nil {
		t.Fatal(err)
	}
	if info.Vector != "AV:N/AC:L/Au:N/C:P/I:P/A:P" {
		t.Errorf("normalised v2 vector = %q", info.Vector)
	}
	if info.Metrics["Au"] != "N" || info.Metrics["AV"] != "N" || len(info.Metrics) != 6 {
		t.Errorf("metrics = %v", info.Metrics)
	}
	v31, err := Parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v31.Metrics["CVSS"]; ok {
		t.Error("the version header must not be reported as a metric")
	}
}

func TestV30AndV31AreDistinguished(t *testing.T) {
	// The same metrics under the two v3 headers keep their own version.
	for vector, want := range map[string]string{
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": V30,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": V31,
	} {
		if got := VersionOf(vector); got != want {
			t.Errorf("VersionOf(%q) = %q, want %q", vector, got, want)
		}
	}
	// A bare v3 vector cannot be versioned and must be refused.
	if _, err := Parse("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"); err == nil {
		t.Error("a v3 vector without its CVSS:3.x header must be rejected")
	}
}

func TestSeverityBandsPerVersion(t *testing.T) {
	cases := []struct {
		version string
		score   float64
		want    string
	}{
		{V40, 0, SeverityNone}, {V40, 0.1, SeverityLow}, {V40, 3.9, SeverityLow},
		{V40, 4.0, SeverityMedium}, {V40, 6.9, SeverityMedium}, {V40, 7.0, SeverityHigh},
		{V40, 8.9, SeverityHigh}, {V40, 9.0, SeverityCritical}, {V40, 10, SeverityCritical},
		{V31, 9.0, SeverityCritical}, {V30, 0, SeverityNone},
		{V2, 0, SeverityLow}, {V2, 3.9, SeverityLow}, {V2, 4.0, SeverityMedium},
		{V2, 6.9, SeverityMedium}, {V2, 7.0, SeverityHigh}, {V2, 9.9, SeverityHigh}, {V2, 10, SeverityHigh},
		{V40, -0.1, ""}, {V40, 10.1, ""}, {V2, math.NaN(), ""},
	}
	for _, c := range cases {
		if got := SeverityFor(c.version, c.score); got != c.want {
			t.Errorf("SeverityFor(%s, %v) = %q, want %q", c.version, c.score, got, c.want)
		}
	}
	if Severity(9.3) != SeverityCritical || Severity(math.Inf(1)) != "" {
		t.Error("Severity must use the v3/v4 bands and reject out-of-range scores")
	}
}

func TestValidateMismatch(t *testing.T) {
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	err := Validate(vector, 7.5)
	if err == nil {
		t.Fatal("a 7.5 claimed for a 9.8 vector must be rejected")
	}
	for _, want := range []string{"7.5", "9.8", "3.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %s", err, want)
		}
	}
	if err := Validate(vector, 9.85); err != nil {
		t.Errorf("9.85 is within the 0.05 tolerance of 9.8: %v", err)
	}
	if err := Validate(vector, 9.86); err == nil {
		t.Error("9.86 is outside the tolerance")
	}
	if err := Validate(vector, math.NaN()); err == nil {
		t.Error("NaN must never validate")
	}
	if err := Validate("CVSS:3.1/AV:N", 9.8); !errors.Is(err, ErrInvalidVector) {
		t.Errorf("an unparseable vector must fail with ErrInvalidVector, got %v", err)
	}
}

func TestV4ThreatAndEnvironmental(t *testing.T) {
	// FIRST: full impact with E:U is lowered to 9.1 (CVSS-BT).
	info, err := Parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U")
	if err != nil {
		t.Fatal(err)
	}
	if info.Base != 10.0 || info.Threat == nil || *info.Threat != 9.1 || info.Score != 9.1 {
		t.Errorf("base/threat/score = %v/%v/%v, want 10.0/9.1/9.1", info.Base, info.Threat, info.Score)
	}
	if err := Validate(info.Vector, 9.1); err != nil {
		t.Errorf("the CVSS-BT score of the vector as written must validate: %v", err)
	}
	if err := Validate(info.Vector, 10.0); err != nil {
		t.Errorf("the CVSS-B score must validate: %v", err)
	}

	// Environmental metrics never leak into Base (FIRST example: CVSS-BE 9.8).
	env, err := Parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MVI:L/MSA:S")
	if err != nil {
		t.Fatal(err)
	}
	if env.Base != 10.0 || env.Score != 9.8 || env.Threat != nil {
		t.Errorf("base/score/threat = %v/%v/%v, want 10.0/9.8/nil", env.Base, env.Score, env.Threat)
	}
}

func TestWithExploitMaturity(t *testing.T) {
	const full = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	const system = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	cases := []struct {
		vector, maturity string
		want             float64
	}{
		{full, MaturityUnreported, 9.1}, // FIRST example
		{full, MaturityAttacked, 10.0},
		{system, MaturityProofOfConcept, 8.9}, // regression value (library output)
		{system, MaturityUnreported, 8.1},     // regression value (library output)
		{system, MaturityAttacked, 9.3},
	}
	for _, c := range cases {
		got, err := WithExploitMaturity(c.vector, c.maturity)
		if err != nil || got != c.want {
			t.Errorf("WithExploitMaturity(%s, E:%s) = %v, %v; want %v", c.vector, c.maturity, got, err, c.want)
		}
	}
	// E:A is the worst case, which unset E (X) already assumes: CVSS-BT
	// with E:A always equals CVSS-B, whatever the base metrics.
	for _, tc := range publishedScores {
		if tc.version != V40 {
			continue
		}
		bt, err := WithExploitMaturity(tc.vector, MaturityAttacked)
		if err != nil || bt != tc.base {
			t.Errorf("%s: BT(E:A) = %v, %v; want base %v", tc.name, bt, err, tc.base)
		}
		p, err := WithExploitMaturity(tc.vector, MaturityProofOfConcept)
		if err != nil || p > tc.base {
			t.Errorf("%s: BT(E:P) = %v, %v; must not exceed base %v", tc.name, p, err, tc.base)
		}
	}
	// An E already in the vector, and environmental metrics, are replaced.
	got, err := WithExploitMaturity(full+"/E:U/MVI:L", MaturityAttacked)
	if err != nil || got != 10.0 {
		t.Errorf("existing E/env metrics must be overridden, got %v, %v", got, err)
	}
	if _, err := WithExploitMaturity("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", MaturityAttacked); err == nil {
		t.Error("v3.1 must be refused")
	}
	if _, err := WithExploitMaturity(full, "H"); err == nil {
		t.Error("a maturity outside A/P/U must be refused")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	bad := []string{
		"", "   ", "garbage", "CVSS:", "CVSS:4.0", "CVSS:4.0/", "CVSS:4.0/AV:N",
		"CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // order
		"CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // value
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/E:A",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
		"CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"AV:N/AC:L/Au:N/C:P/I:P", "(AV:N/AC:L/Au:N/C:P/I:P/A:P", "()",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P" + strings.Repeat("/E:F", 40),
		"CVSS:4.0/" + strings.Repeat("A", MaxVectorLen),
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\x00",
	}
	for _, v := range bad {
		info, err := Parse(v)
		if err == nil {
			t.Errorf("Parse(%q) accepted: %+v", v, info)
			continue
		}
		if !errors.Is(err, ErrInvalidVector) {
			t.Errorf("Parse(%q) error %v does not wrap ErrInvalidVector", v, err)
		}
		if VersionOf(v) != "" {
			t.Errorf("VersionOf(%q) should be empty", v)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, tc := range publishedScores {
		f.Add(tc.vector)
	}
	f.Add("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:P/VC:N/VI:H/VA:H/SC:N/SI:L/SA:L/E:P/CR:H/IR:M/AR:H/MAV:A/MAT:P/MPR:N/MVI:H/MVA:N/MSI:H/MSA:N/S:N/V:C/U:Amber")
	f.Add("(AV:N/AC:L/Au:N/C:P/I:P/A:P/E:F/RL:OF/RC:C)")
	f.Add("CVSS:2.0/" + strings.Repeat("/", 30))
	f.Fuzz(func(t *testing.T, vector string) {
		info, err := Parse(vector)
		if err != nil {
			return
		}
		if info.Base < 0 || info.Base > 10 || info.Score < 0 || info.Score > 10 {
			t.Fatalf("Parse(%q) score out of range: %+v", vector, info)
		}
		if info.Severity == "" {
			t.Fatalf("Parse(%q) has no severity: %+v", vector, info)
		}
		// The normalised vector is itself a valid vector of the same score.
		again, err := Parse(info.Vector)
		if err != nil || again.Base != info.Base || again.Version != info.Version {
			t.Fatalf("normalised %q does not round-trip: %+v, %v", info.Vector, again, err)
		}
		if err := Validate(vector, info.Base); err != nil {
			t.Fatalf("Validate rejects the computed score: %v", err)
		}
		if info.Version == V40 {
			if _, err := WithExploitMaturity(vector, MaturityProofOfConcept); err != nil {
				t.Fatalf("WithExploitMaturity on a parsed v4 vector: %v", err)
			}
		}
	})
}
