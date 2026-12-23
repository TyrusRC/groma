package targets

import (
	"errors"
	"net/netip"
	"testing"
)

func TestExclusion(t *testing.T) {
	lookup := func(host string) ([]netip.Addr, error) {
		if host == "db.example.com" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")}, nil
		}
		return nil, errors.New("no such host")
	}
	e, err := ParseExclusion([]string{"10.0.0.5", " 10.1.0.0/16", "10.2.0.10-20", "10.3.0.0-10.3.1.0", "2001:db8:1::/48", "0.0.0.0/8", "db.example.com"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"10.0.0.5": true, "10.0.0.4": false, "10.0.0.6": false,
		"10.1.0.0": true, "10.1.255.255": true, "10.2.0.0": false,
		"10.2.0.9": false, "10.2.0.10": true, "10.2.0.20": true, "10.2.0.21": false,
		"10.3.0.255": true, "10.3.1.1": false,
		"2001:db8:1:ffff::1": true, "2001:db8:2::": false,
		"0.255.255.255": true, "1.0.0.0": false,
		"db.example.com": true, "db.example.com.": true, "Db.Example.Com": true, "www.example.com": false,
		"192.0.2.9": true, "2001:db8::9": true, "::ffff:10.0.0.5": true,
	} {
		if got := e.ContainsHost(host); got != want {
			t.Errorf("ContainsHost(%s) = %v, want %v", host, got, want)
		}
	}

	var none *Exclusion
	if none.ContainsHost("10.0.0.5") || none.ContainsAddr(netip.MustParseAddr("10.0.0.5")) || none.Specs() != nil {
		t.Error("a nil exclusion excludes nothing")
	}
	for _, bad := range []string{"", "10.0.0", "10.0.0.256", "10.0.0.*", "10.0.0.0/33", "10.0.0.9-3", "10.0.0.1:80", "gone.example.com", "::ffff:10.0.0.0/120"} {
		if _, err := ParseExclusion([]string{"10.0.0.1", bad}, lookup); err == nil {
			t.Errorf("%q must be refused, not ignored", bad)
		}
	}
}
