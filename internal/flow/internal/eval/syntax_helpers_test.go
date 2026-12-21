package eval

import (
	"strings"
	"testing"
)

func TestAuxiliaryScannersHonorEscapedQuotes(t *testing.T) {
	even := `{"x\\":1} tail}`
	if got, want := matchingDelimiter(even, 0, '{', '}'), strings.IndexByte(even, '}'); got != want {
		t.Fatalf("matchingDelimiter even=%d, want %d", got, want)
	}
	odd := `{"x\"}":1} tail}`
	if got, want := matchingDelimiter(odd, 0, '{', '}'), strings.Index(odd, ":1}")+2; got != want {
		t.Fatalf("matchingDelimiter odd=%d, want %d", got, want)
	}
	conditional := `"not?yet" == "not?yet"?true#false`
	if got, want := topLevelQuestion(conditional), strings.LastIndexByte(conditional, '?'); got != want {
		t.Fatalf("topLevelQuestion=%d, want %d", got, want)
	}
}
