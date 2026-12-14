package netutil

import "testing"

func TestSanitizeTextDropsInvisibleFormatChars(t *testing.T) {
	in := "a​b c d\ufeffe؜f"
	if got := SanitizeText(in, 64); got != "abcdef" {
		t.Fatalf("got %q", got)
	}
}
