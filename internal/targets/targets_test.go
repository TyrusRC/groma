package targets

import (
	"reflect"
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	tests := []struct {
		name  string
		specs []string
		want  []string
	}{
		{
			name:  "plain ipv4 passthrough",
			specs: []string{"10.0.0.5"},
			want:  []string{"10.0.0.5"},
		},
		{
			name:  "hostname passthrough",
			specs: []string{"scanme.nmap.org"},
			want:  []string{"scanme.nmap.org"},
		},
		{
			name:  "url is reduced to its hostname",
			specs: []string{"https://www.example.com/", "http://example.com:8080/a?b=1"},
			want:  []string{"www.example.com", "example.com"},
		},
		{
			name:  "url with ipv6 literal",
			specs: []string{"http://[::1]:80/"},
			want:  []string{"::1"},
		},
		{
			name:  "cidr /30 includes network and broadcast",
			specs: []string{"10.0.0.0/30"},
			want:  []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"},
		},
		{
			name:  "cidr /32 is a single host",
			specs: []string{"192.168.1.1/32"},
			want:  []string{"192.168.1.1"},
		},
		{
			name:  "last-octet range",
			specs: []string{"10.0.0.1-3"},
			want:  []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"},
		},
		{
			name:  "full-ip range",
			specs: []string{"10.0.0.254-10.0.1.1"},
			want:  []string{"10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"},
		},
		{
			name:  "dedup overlapping cidr and explicit host, first-seen order",
			specs: []string{"10.0.0.1", "10.0.0.0/30"},
			want:  []string{"10.0.0.1", "10.0.0.0", "10.0.0.2", "10.0.0.3"},
		},
		{
			name:  "whitespace and empty tokens ignored",
			specs: []string{"  10.0.0.5 ", "", "   "},
			want:  []string{"10.0.0.5"},
		},
		{
			name:  "ipv6 single host passthrough",
			specs: []string{"::1"},
			want:  []string{"::1"},
		},
		{
			name:  "ipv6 /126 cidr",
			specs: []string{"2001:db8::/126"},
			want:  []string{"2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Expand(tt.specs)
			if err != nil {
				t.Fatalf("Expand(%v) error: %v", tt.specs, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Expand(%v) = %v, want %v", tt.specs, got, tt.want)
			}
		})
	}
}

func TestExpandErrors(t *testing.T) {
	tests := []struct {
		name  string
		specs []string
	}{
		{"descending last-octet range", []string{"10.0.0.5-1"}},
		{"descending full-ip range", []string{"10.0.0.10-10.0.0.1"}},
		{"range across address families", []string{"10.0.0.1-::5"}},
		{"garbage range bound", []string{"10.0.0.1-nope"}},
		{"bad cidr", []string{"10.0.0.0/33"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Expand(tt.specs); err == nil {
				t.Errorf("Expand(%v) = nil error, want error", tt.specs)
			}
		})
	}
}

// A /8 would be 16M addresses; materializing it is a memory bomb, so
// Expand must refuse anything above MaxTargets rather than try.
func TestExpandRefusesOversizedRange(t *testing.T) {
	if _, err := Expand([]string{"10.0.0.0/8"}); err == nil {
		t.Fatalf("Expand(/8) = nil error, want over-limit error")
	}
	// A /16 (65 536 addresses) is right at the ceiling and must succeed.
	got, err := Expand([]string{"10.0.0.0/16"})
	if err != nil {
		t.Fatalf("Expand(/16) error: %v", err)
	}
	if len(got) != 65536 {
		t.Fatalf("Expand(/16) returned %d addresses, want 65536", len(got))
	}
}

func TestExpandIPv6Forms(t *testing.T) {
	tests := []struct {
		name  string
		specs []string
		want  []string
	}{
		{"bracketed literal", []string{"[::1]"}, []string{"::1"}},
		{"bracketed literal dedupes with bare", []string{"[2001:db8::1]", "2001:db8::1"}, []string{"2001:db8::1"}},
		{"non-canonical literal is canonicalized", []string{"2001:0db8:0000::0001"}, []string{"2001:db8::1"}},
		{"zone is kept", []string{"fe80::1%eth0", "[fe80::2%eth0]"}, []string{"fe80::1%eth0", "fe80::2%eth0"}},
		{"ipv4-mapped is reduced to ipv4", []string{"::ffff:10.0.0.5", "10.0.0.5"}, []string{"10.0.0.5"}},
		{"ipv6 range", []string{"2001:db8::1-2001:db8::3"}, []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Expand(tt.specs)
			if err != nil {
				t.Fatalf("Expand(%v) error: %v", tt.specs, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Expand(%v) = %v, want %v", tt.specs, got, tt.want)
			}
		})
	}
}

func TestExpandIPv6CIDRCap(t *testing.T) {
	got, err := Expand([]string{"2001:db8::/120"})
	if err != nil || len(got) != 256 || got[0] != "2001:db8::" || got[255] != "2001:db8::ff" {
		t.Fatalf("/120: %d addresses, err %v", len(got), err)
	}
	if got, err := Expand([]string{"2001:db8::/112"}); err != nil || len(got) != MaxTargets {
		t.Fatalf("/112 is exactly the cap: %d, %v", len(got), err)
	}
	// A /64 is 2^64 addresses: refused from the prefix length, instantly,
	// not after materializing 65 536 of them.
	for _, spec := range []string{"2001:db8::/64", "2001:db8::/111", "::/0", "10.0.0.0/15"} {
		if _, err := Expand([]string{spec}); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("%s: want a size-limit error, got %v", spec, err)
		}
	}
}

func TestExpandRejectsMalformedHosts(t *testing.T) {
	for _, spec := range []string{"[10.0.0.1]", "[not-an-ip]", "example.com:22", "[::1]:22", "::1::2", "host]"} {
		if _, err := Expand([]string{spec}); err == nil {
			t.Errorf("%q: accepted", spec)
		}
	}
}
