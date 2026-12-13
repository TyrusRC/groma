package discovery

import (
	"strings"
	"testing"
)

func TestEmbeddedAppDataLoads(t *testing.T) {
	sigs, err := parseAppData(builtinAppsYAML, "data/apps.yaml")
	if err != nil {
		t.Fatalf("embedded app data must load under the strict loader: %v", err)
	}
	if len(sigs) == 0 {
		t.Fatal("no app signatures shipped")
	}
	for _, s := range sigs {
		if len(s.requests) > maxAppRequestsPerPort-1 {
			t.Errorf("%s: %d requests leave no room for the root fetch", s.name, len(s.requests))
		}
	}
}

func TestParseAppDataRejectsInvalidSignatures(t *testing.T) {
	const valid = `
  - name: demo
    product: Demo
    service: demo
    cpe: cpe:/a:demo:demo
    trigger: {ports: [8080]}
    requests:
      - path: /api/version
        extract: {from: json, key: version}
`
	if _, err := parseAppData([]byte("version: 1\napps:"+valid), "t"); err != nil {
		t.Fatalf("baseline must load: %v", err)
	}
	cases := map[string]string{
		"unknown key":         strings.Replace(valid, "service: demo", "service: demo\n    method: POST", 1),
		"no trigger":          strings.Replace(valid, "trigger: {ports: [8080]}", "trigger: {}", 1),
		"dot segment":         strings.Replace(valid, "/api/version", "/api/../etc/passwd", 1),
		"query string":        strings.Replace(valid, "/api/version", "/api/version?x=1", 1),
		"relative path":       strings.Replace(valid, "/api/version", "api/version", 1),
		"absolute url":        strings.Replace(valid, "/api/version", "http://evil/x", 1),
		"bad extract":         strings.Replace(valid, "from: json", "from: cookie", 1),
		"body without regex":  strings.Replace(valid, "{from: json, key: version}", "{from: body}", 1),
		"regex without group": strings.Replace(valid, "key: version}", "key: version, regex: '\\d+'}", 1),
		"versioned cpe":       strings.Replace(valid, "cpe:/a:demo:demo", "cpe:/a:demo:demo:1.0", 1),
		"bad port":            strings.Replace(valid, "[8080]", "[70000]", 1),
		"header regex alone":  strings.Replace(valid, "trigger: {ports: [8080]}", "trigger: {header_regex: x}", 1),
		"bad json path":       strings.Replace(valid, "key: version", "key: 'a..b'", 1),
		"too many requests":   valid + strings.Repeat("      - path: /x\n        extract: {from: json, key: v}\n", 3),
		"bad regex":           strings.Replace(valid, "trigger: {ports: [8080]}", "trigger: {body: '('}", 1),
	}
	for name, body := range cases {
		if _, err := parseAppData([]byte("version: 1\napps:"+body), "t"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseAppData([]byte("version: 1\napps:"+valid+strings.TrimPrefix(valid, "\n")), "t"); err == nil {
		t.Error("duplicate names accepted")
	}
	if _, err := parseAppData([]byte("version: 2\napps:"+valid), "t"); err == nil {
		t.Error("wrong schema version accepted")
	}
	if _, err := parseAppData([]byte("version: 1\napps:"+valid+"---\nversion: 1\n"), "t"); err == nil {
		t.Error("second YAML document accepted")
	}
}

func TestCleanAppVersion(t *testing.T) {
	cases := map[string]string{
		"8.3.0":              "8.3.0",
		" v1.27.3+k3s1 ":     "1.27.3+k3s1",
		"V2.0":               "2.0",
		"11.2.1+security-01": "11.2.1+security-01",
		"1.0 beta":           "",
		"1.0;rm":             "",
		"v":                  "",
		"x1.0":               "",
		"1.0\x1b[31m":        "",
	}
	for in, want := range cases {
		if got := cleanAppVersion(in); got != want {
			t.Errorf("cleanAppVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
