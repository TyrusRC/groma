package netutil

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTextRunes caps a sanitized network-derived value: a banner or
// certificate name is a signal for a report, not a blob to store.
const MaxTextRunes = 256

// SanitizeText makes a value read from a remote peer safe to print to a
// terminal or embed in a report: it drops C0 controls, DEL, C1 controls
// (which include the 8-bit CSI that some terminals honour), invalid UTF-8
// and bidirectional-override characters, then trims surrounding space and
// caps the result at maxRunes runes (maxRunes <= 0 means MaxTextRunes).
// Printable non-ASCII text such as an internationalised certificate name is
// kept.
func SanitizeText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxTextRunes
	}
	var b strings.Builder
	b.Grow(min(len(s), maxRunes*utf8.UTFMax))
	kept := 0
	for i := 0; i < len(s) && kept < maxRunes; {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size <= 1 {
			continue // invalid byte
		}
		if unicode.IsControl(r) || isBidiControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		b.WriteRune(r)
		kept++
	}
	return strings.TrimSpace(b.String())
}

// isBidiControl reports the Unicode bidirectional embedding, override and
// isolate characters, which can make a terminal render text in a different
// order than it is stored.
func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f
}
