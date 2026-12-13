package creds

import (
	"context"
	"testing"
)

func TestRegistryAndCheckersStayInSync(t *testing.T) {
	for _, service := range []string{"ssh", "sftp", "ftp", "postgresql", "mariadb", "redis", "mongodb", "mssql", "vnc", "ldap", "snmp", "grafana"} {
		checker, ok := Lookup(service)
		if !ok || checker.Check == nil || checker.DefaultPort == 0 {
			t.Errorf("%s: incomplete registration %+v", service, checker)
		}
		if Checkers[service] == nil {
			t.Errorf("%s missing from legacy Checkers map", service)
		}
	}
	if _, ok := Lookup("no-such-service"); ok {
		t.Error("unknown service must not resolve")
	}
}

func TestRegisterPluggable(t *testing.T) {
	called := false
	Register(Checker{Services: []string{"unit-test-svc"}, DefaultPort: 1, Check: func(context.Context, string, int, []Pair) (*Hit, error) {
		called = true
		return &Hit{Service: "unit-test-svc"}, nil
	}})
	DefaultPairs["unit-test-svc"] = []Pair{{"a", "b"}}
	t.Cleanup(func() {
		registryMu.Lock()
		delete(registry, "unit-test-svc")
		delete(Checkers, "unit-test-svc")
		registryMu.Unlock()
		delete(DefaultPairs, "unit-test-svc")
	})
	hit, err := Check(context.Background(), "unit-test-svc", "127.0.0.1", 1)
	if err != nil || hit == nil || !called {
		t.Errorf("registered checker not dispatched: %+v %v", hit, err)
	}
}

func TestEveryCheckerServiceHasPairs(t *testing.T) {
	for service := range Checkers {
		if len(DefaultPairs[service]) == 0 {
			t.Errorf("%s has a checker but no default pairs", service)
		}
	}
}

func TestDefaultPairsAreBoundedAndUnique(t *testing.T) {
	for service, pairs := range DefaultPairs {
		if len(pairs) > maxPairsPerService {
			t.Errorf("%s: %d pairs exceeds cap %d", service, len(pairs), maxPairsPerService)
		}
		seen := map[Pair]bool{}
		for _, p := range pairs {
			if seen[p] {
				t.Errorf("%s: duplicate pair %+v", service, p)
			}
			seen[p] = true
		}
	}
}

func TestNormalizePairsCapsAndDedupes(t *testing.T) {
	var in []Pair
	for i := 0; i < 30; i++ {
		in = append(in, Pair{User: "u", Password: string(rune('a' + i%26))})
	}
	in = append(in, in[0])
	out := normalizePairs(in)
	if len(out) != maxPairsPerService {
		t.Errorf("want %d pairs, got %d", maxPairsPerService, len(out))
	}
	if got := normalizePairs([]Pair{{"a", "b"}, {"a", "b"}}); len(got) != 1 {
		t.Errorf("duplicates kept: %v", got)
	}
}

func TestLockoutGuard(t *testing.T) {
	var g lockoutGuard
	if g.record(true) != nil {
		t.Fatal("first signal must be tolerated")
	}
	if g.record(false) != nil || g.record(true) != nil {
		t.Fatal("a clean attempt must reset the streak")
	}
	if g.record(true) == nil {
		t.Fatal("consecutive signals must stop the probe")
	}
	if !looksLikeLockout("Account temporarily LOCKED") || looksLikeLockout("530 Login incorrect") {
		t.Error("lockout phrase detection wrong")
	}
}
