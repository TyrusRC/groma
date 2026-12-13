package netutil

import (
	"strings"
	"testing"
)

func TestSanitizeTextStripsControlCharacters(t *testing.T) {
	cases := map[string]string{
		"vsFTPd 3.0.3\x1b[2J\x1b]0;pwned\x07": "vsFTPd 3.0.3[2J]0;pwned",
		"a\x00b\x7fc\r\n":                     "abc",
		"x\u009b31my":                         "x31my", // C1 CSI
		"evil\u202etxt.exe":                   "eviltxt.exe",
		"bad\xffutf8":                         "badutf8",
		"  münchen.example  ":                 "münchen.example",
	}
	for in, want := range cases {
		if got := SanitizeText(in, 0); got != want {
			t.Errorf("SanitizeText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSanitizeTextCapsLength(t *testing.T) {
	if got := SanitizeText(strings.Repeat("é", 1000), 10); got != strings.Repeat("é", 10) {
		t.Errorf("got %q", got)
	}
	if got := SanitizeText(strings.Repeat("a", 1000), 0); len(got) != MaxTextRunes {
		t.Errorf("default cap: got %d runes", len(got))
	}
}
