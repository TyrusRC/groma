package checks

import "testing"

// Device versions identified over SNMP flow through the upstream
// comparator; Cisco train notation must order sensibly within one train
// and never panic.
func TestCompareVersionsCiscoTrainNotation(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"12.2(55)SE5", "12.2(55)SE10", -1},
		{"15.2(4)M", "15.2(4)M1", -1},
		{"15.2(4)M1", "15.2(4)M1", 0},
		{"15.2(7)E", "15.2(4)E", 1},
		{"7.3(8)N1(1)", "7.3(8)N1(2)", -1},
	}
	for _, tc := range cases {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	for _, v := range []string{"(", ")", "()", "1.(", "((((", "15.2()M"} {
		compareVersions(v, "15.2(4)M")
	}
}

func TestDeviceObservationMatchesCheck(t *testing.T) {
	c := &Check{
		ID:   "test-ios-xe",
		Info: Info{Name: "t"},
		Service: ServiceMatch{
			CPE:      "cpe:/o:cisco:ios_xe",
			Affected: []AffectedRange{{Introduced: "17.3", Fixed: "17.3.8"}},
		},
	}
	obs := Observation{Host: "h", Port: 161, Protocol: "udp", Product: "Cisco IOS XE", Version: "17.3.4",
		CPEs: []string{"cpe:/o:cisco:ios_xe"}, Source: SourceSNMP}
	res := c.Match(obs)
	if !res.Matched || res.Unconfirmed {
		t.Fatalf("device observation should match confirmed, got %+v", res)
	}
	obs.Version = "17.3.8"
	if c.Matches(obs) {
		t.Error("fixed version matched")
	}
}
