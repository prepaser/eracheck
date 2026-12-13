package model

import (
	"slices"
	"testing"
)

func TestExpressionTokenCursor(t *testing.T) {
	cursor := NewExpressionTokenCursor(`FUNC(1e-2, "a\\\"b") && VALUE:0`)
	var got []string
	for {
		token, ok := cursor.Pop()
		if !ok {
			break
		}
		got = append(got, token)
	}
	want := []string{"FUNC", "(", "1e-2", ",", `"a\\\"b"`, ")", "&&", "VALUE", ":", "0"}
	if !slices.Equal(got, want) {
		t.Fatalf("tokens = %#v, want %#v", got, want)
	}
}

func TestExpressionTokenCursorRejectsUnclosedString(t *testing.T) {
	cursor := NewExpressionTokenCursor(`"unterminated`)
	if token, ok := cursor.Pop(); !ok || token != `"unterminated` {
		t.Fatalf("first token = %q, %v", token, ok)
	}
	if token, ok := cursor.Pop(); !ok || token != "\x00" {
		t.Fatalf("invalid marker = %q, %v", token, ok)
	}
}

func TestExpressionTokenCursorTakeAndDone(t *testing.T) {
	cursor := NewExpressionTokenCursor("VALUE == 1")
	if cursor.Done() || cursor.Take("OTHER") || !cursor.Take("VALUE") || !cursor.Take("==") || !cursor.Take("1") || !cursor.Done() {
		t.Fatal("Take or Done advanced the token cursor incorrectly")
	}
}

func TestFormattedNumericScanHandlesMalformedInitializerWithoutPanic(t *testing.T) {
	body := `@@\@1?\\@0b1p-1\@\@1?`
	source := `@"` + body + `"`
	ExpressionContainsNativeInvalidNumericLiteral(source)
	formattedBodyContainsNativeInvalidNumericLiteral(body)
}
