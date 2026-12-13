package reporting

import (
	"testing"

	"github.com/TyrusRC/groma/internal/core"
)

func TestNetworkURIBracketsIPv6(t *testing.T) {
	if got := networkURI(&core.Finding{Host: "::1", Port: 22}); got != "network://[::1]:22" {
		t.Fatalf("got %q", got)
	}
	if got := networkURI(&core.Finding{Host: "::1"}); got != "network://[::1]" {
		t.Fatalf("got %q", got)
	}
	if got := networkURI(&core.Finding{Host: "10.0.0.5", Port: 80}); got != "network://10.0.0.5:80" {
		t.Fatalf("got %q", got)
	}
}
