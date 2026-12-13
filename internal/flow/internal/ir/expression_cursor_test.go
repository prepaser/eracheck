package ir

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestExpressionTokenCursor(t *testing.T) {
	source := `A:1 >= 0x2p+3 && F("a\"b", -1)`
	cursor := model.NewExpressionTokenCursor(source)
	var got []string
	for {
		token, ok := cursor.Pop()
		if !ok {
			break
		}
		got = append(got, token)
	}
	want := []string{"A", ":", "1", ">=", "0x2p+3", "&&", "F", "(", `"a\"b"`, ",", "-", "1", ")"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens = %#v, want %#v", got, want)
	}
}

func TestExpressionTokenCursorMarksUnclosedString(t *testing.T) {
	cursor := model.NewExpressionTokenCursor(`"open`)
	var got []string
	for {
		token, ok := cursor.Pop()
		if !ok {
			break
		}
		got = append(got, token)
	}
	if want := []string{`"open`, "\x00"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens = %#v, want %#v", got, want)
	}
	if _, _, ok := ParseScratchExpr(`"open`); ok {
		t.Fatal("unclosed string parsed")
	}
}

func TestExpressionScratchPoolResetsArena(t *testing.T) {
	arena := AcquireExpressionScratch()
	if _, ok := ParseExprInto(arena, `F("value", 1)`); !ok {
		t.Fatal("expression parse failed")
	}
	ReleaseExpressionScratch(arena)

	arena = AcquireExpressionScratch()
	defer ReleaseExpressionScratch(arena)
	if arena.NodeCount() != 1 || arena.ArgCount() != 0 || arena.SymbolCount() != 1 {
		t.Fatalf("scratch was not reset: nodes=%d args=%d symbols=%d",
			arena.NodeCount(), arena.ArgCount(), arena.SymbolCount())
	}
}
