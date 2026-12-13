package ir

import (
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLexLinePreservesTokenSpans(t *testing.T) {
	source := "  PRINTFORM \"한글;값\", TARGET:1 ; comment"
	tokens := lexLine(source)
	for i, token := range tokens {
		if token.byte < 0 || token.width <= 0 || token.byte+token.width > len(source) {
			t.Fatalf("token %d has invalid span: %#v", i, token)
		}
		if got := source[token.byte : token.byte+token.width]; got != token.Text {
			t.Fatalf("token %d span = %q, want %q", i, got, token.Text)
		}
		if i > 0 && tokens[i-1].byte+tokens[i-1].width > token.byte {
			t.Fatalf("tokens overlap: %#v %#v", tokens[i-1], token)
		}
	}
	if len(tokens) != 6 || tokens[1].Kind != model.TokenString || tokens[1].Text != `"한글;값"` {
		t.Fatalf("tokens = %#v", tokens)
	}
}

func FuzzLexLineSpans(f *testing.F) {
	for _, source := range []string{
		`PRINTV VALUE:1`,
		`CALL FUNC("a;b", @"%VALUE%") ; ignored`,
		"한글 함수(값)",
		string([]byte{0xff, ' ', ';'}),
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		last := 0
		for i, token := range lexLine(source) {
			if token.width <= 0 || token.byte < last || token.byte+token.width > len(source) {
				t.Fatalf("token %d has invalid span: %#v", i, token)
			}
			if source[token.byte:token.byte+token.width] != token.Text {
				t.Fatalf("token %d text does not match its span: %#v", i, token)
			}
			last = token.byte + token.width
		}
	})
}

func FuzzWhitespaceFieldCursorParity(f *testing.F) {
	for _, source := range []string{
		"", " A  B\tC ", "한글\u3000값", "\r\nA\vB", string([]byte{0xff, ' ', 'A'}),
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		assertWhitespaceFieldCursorParity(t, source)
	})
}

func assertWhitespaceFieldCursorParity(t *testing.T, source string) {
	t.Helper()
	cursor := newWhitespaceFieldCursor(source)
	var got []string
	for {
		field, start, end, ok := cursor.Next()
		if !ok {
			break
		}
		if start < 0 || end < start || end > len(source) || source[start:end] != field {
			t.Fatalf("invalid field span %d:%d in %q", start, end, source)
		}
		got = append(got, field)
	}
	want := strings.FieldsFunc(source, model.IsSyntaxSpace)
	if !slices.Equal(got, want) {
		t.Fatalf("fields(%q) = %#v, want %#v", source, got, want)
	}
	if whitespaceFieldCount(source) != len(want) || compactWhitespaceFields(source) != strings.Join(want, "") {
		t.Fatalf("derived fields differ for %q", source)
	}
}
