package pathencoding

import (
	"testing"
	"unicode/utf8"
)

func TestFilesystemPathRoundTrip(t *testing.T) {
	for _, test := range []struct{ path, encoded, format string }{
		{"a%FE.erb", "a%FE.erb", ""},
		{"\ufffd.erb", "\ufffd.erb", ""},
		{"a\xff%\n.erb", "a%FF%25%0A.erb", "percent-byte"},
		{"\u00e9/\xfe.erb", "\u00e9/%FE.erb", "percent-byte"},
		{"\xc0\xaf.erb", "%C0%AF.erb", "percent-byte"},
	} {
		encoded, format := Encode(test.path)
		if encoded != test.encoded || format != test.format || !utf8.ValidString(encoded) {
			t.Fatalf("encoded %q = %q (%q), want %q (%q)", test.path, encoded, format, test.encoded, test.format)
		}
		decoded, err := Decode(encoded, format)
		if err != nil || decoded != test.path {
			t.Fatalf("round trip %q via %q (%q) = %q, %v", test.path, encoded, format, decoded, err)
		}
	}
	for _, input := range []struct{ path, format string }{{"%", "percent-byte"}, {"%G0", "percent-byte"}, {"a.erb", "unknown"}} {
		if _, err := Decode(input.path, input.format); err == nil {
			t.Fatalf("accepted invalid encoding: %+v", input)
		}
	}
}
