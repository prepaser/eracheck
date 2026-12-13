package defaults

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestExpressionSourcePreservesFormattedEscapes(t *testing.T) {
	for _, source := range []string{`@"\{1/0\}"`, `@"\{1/0\}{1}"`, `@""`} {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, source)
		if !ok {
			t.Fatalf("cannot parse %q", source)
		}
		if got := ExpressionSource(&store, id); got != source {
			t.Errorf("source=%q, got %q", source, got)
		}
	}
}

func TestSelectorSourceKeepsGrouping(t *testing.T) {
	for _, source := range []string{"ITEMPRICE:KEY", "ITEMPRICE:(KEY)"} {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, source)
		if !ok {
			t.Fatalf("parse %q", source)
		}
		rebuilt := ExpressionSource(&store, id)
		other := model.NewExprStore()
		otherID, ok := model.ParseExpression(&other, rebuilt)
		if !ok {
			t.Fatalf("parse rebuilt %q", rebuilt)
		}
		a, _ := store.Node(id)
		b, _ := other.Node(otherID)
		original, _ := store.Node(store.Args(a)[0])
		reparsed, _ := other.Node(other.Args(b)[0])
		if original.Grouped() != reparsed.Grouped() {
			t.Fatalf("%q -> %q changed grouping", source, rebuilt)
		}
	}
}
