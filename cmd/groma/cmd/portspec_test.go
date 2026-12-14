package cmd

import (
	"reflect"
	"testing"
)

func TestParsePortSpecDedupSortAndEmpty(t *testing.T) {
	got, err := parsePortSpec("443,80,80,1-3,2-4")
	if err != nil || !reflect.DeepEqual(got, []int{1, 2, 3, 4, 80, 443}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{",", " ", ""} {
		if _, err := parsePortSpec(bad); err == nil {
			t.Errorf("%q must be an error", bad)
		}
	}
}
