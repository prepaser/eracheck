package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestForSourceAcceptsKnownExactNames(t *testing.T) {
	policy := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	source := CompileSource("MAIN.ERB", []source.Line{{ID: 1, Text: "@main", Active: true}, {ID: 2, Text: "#DIM values", Active: true}, {ID: 3, Text: "FOR i, 0, 2", Active: true}, {ID: 4, Text: "values:i = 0", Active: true}, {ID: 5, Text: "NEXT", Active: true}}, policy)
	if source == nil {
		t.Fatal("exact source did not compile")
	}
	scope, ok := source.Bind(source.Digest(), 3, 4)
	if !ok || !scope.localScalars()["values"] {
		t.Fatal("exact loop scope did not bind")
	}
}
func TestForExecutionExactCounterCasingDoesNotCertifyGuard(t *testing.T) {
	policy := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	source := &Source{NamePolicy: policy}
	resolver := newForExecutionGateResolver(source)
	arena := newExecutionArena(policy)
	expression, _ := parseExpressionIn(arena, "I == 0")
	if forExecutionConditionCertain(expression, "i", resolver) {
		t.Fatal("distinct counter spelling certified")
	}
}
