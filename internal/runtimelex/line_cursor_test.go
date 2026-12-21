package runtimelex

import "testing"

func TestLineCursorMixedTerminatorsAndSpans(t *testing.T) {
	cursor := NewLineCursor("a\r\nb\rc\n")
	for i, want := range []struct {
		text   string
		offset uint32
	}{{"a", 0}, {"b", 3}, {"c", 5}} {
		text, line, offset, length, ok := cursor.NextSpan()
		if !ok || text != want.text || line != i+1 || offset != want.offset || length != 1 {
			t.Fatalf("line %d: %q %d %d %d %t", i, text, line, offset, length, ok)
		}
	}
	if _, _, ok := cursor.Next(); ok {
		t.Fatal("unexpected trailing line")
	}
}
