package ir

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestImportedExpressionPreservesFormattedSource(t *testing.T) {
	source := NewExprArena()
	id, ok := ParseExprInto(source, `STRLENS(@"\{literal\}{USER_N++}")`)
	if !ok {
		t.Fatal("source expression was not parsed")
	}
	destination := NewExprArena()
	imported := destination.Intern(source.Expression(id))
	call := destination.NodeAt(imported)
	if call.Kind != model.ExprCall || call.Count != 1 {
		t.Fatalf("imported expression = %#v", call)
	}
	value := destination.NodeAt(destination.ArgumentAt(int(call.Left)))
	if !value.FormattedDynamic() || destination.SymbolValue(value.FormattedSource()) != `\{literal\}{USER_N++}` {
		t.Fatalf("imported formatted source = %#v %q", value, destination.SymbolValue(value.FormattedSource()))
	}
}

func TestExpressionSourcePreservesFormattedBody(t *testing.T) {
	for _, source := range []string{`@""`, `@"\{literal\}"`, `@"{USER_N++}"`} {
		arena := NewExprArena()
		id, ok := ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("could not parse %s", source)
		}
		if got := ExpressionSourceID(arena, id); got != source {
			t.Errorf("source = %q, want %q", got, source)
		}
	}
}
