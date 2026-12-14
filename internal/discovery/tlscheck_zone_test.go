package discovery

import "testing"

func TestIsIPLiteralAcceptsZonedIPv6(t *testing.T) {
	for _, h := range []string{"fe80::1%eth0", "::1", "10.0.0.1", "[::1]"} {
		if !isIPLiteral(h) {
			t.Errorf("%s should be an IP literal", h)
		}
	}
	if isIPLiteral("example.com") || isIPLiteral("") {
		t.Error("hostnames are not IP literals")
	}
	if cfg := inspectionTLSConfig("fe80::1%eth0", 0, 0); cfg.ServerName != "" {
		t.Errorf("zoned IP leaked into SNI: %q", cfg.ServerName)
	}
}
