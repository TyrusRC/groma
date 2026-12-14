package cmd

import (
	"testing"

	"github.com/TyrusRC/groma/internal/discovery"
)

func TestProductObserved(t *testing.T) {
	cases := []struct {
		name string
		si   discovery.ServiceInfo
		want bool
	}{
		{"generic label only", discovery.ServiceInfo{Product: "tls", Service: "tls"}, false},
		{"memcached with version and CPE", discovery.ServiceInfo{Product: "memcached", Service: "memcached", Version: "1.5.6", CPEs: []string{"cpe:/a:memcached:memcached"}}, true},
		{"distinct product with version", discovery.ServiceInfo{Product: "vsftpd", Service: "ftp", Version: "3.0.2"}, true},
		{"no product", discovery.ServiceInfo{Service: "ftp", Version: "1"}, false},
	}
	for _, c := range cases {
		if got := productObserved(&c.si); got != c.want {
			t.Errorf("%s: productObserved = %v, want %v", c.name, got, c.want)
		}
	}
}
