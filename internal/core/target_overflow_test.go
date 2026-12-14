package core

import "testing"

func TestNewTargetPortOverflowAndBrackets(t *testing.T) {
	for _, raw := range []string{"h:18446744073709551696", "h:18446744073709551617", "h:65536", "h:0"} {
		if tg, err := NewTarget(raw); err == nil {
			t.Errorf("%s accepted as %+v", raw, tg)
		}
	}
	tg, err := NewTarget("[::1]")
	if err != nil || tg.Host != "::1" {
		t.Errorf("bare bracketed IPv6: %+v %v", tg, err)
	}
}
