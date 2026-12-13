package integration

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestConstantEvaluationRespectsMethodBindings(t *testing.T) {
	for _, test := range []struct {
		name       string
		policy     pkpolicy.NamePolicy
		functions  map[string]flowir.Function
		expression string
		known      bool
	}{
		{"builtin", pkpolicy.NamePolicy{}, nil, "MAX(-1,-2)", true},
		{"override", pkpolicy.NamePolicy{}, map[string]flowir.Function{"MAX": {Expression: true, Definite: true}}, "MAX(-1,-2)", false},
		{"exact builtin", pkpolicy.NamePolicy{Configured: true, Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact}, nil, "MAX(-1,-2)", true},
		{"exact user", pkpolicy.NamePolicy{Configured: true, Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact}, map[string]flowir.Function{"max": {Expression: true, Definite: true}}, "max(-1,-2)", false},
		{"unknown", pkpolicy.NamePolicy{Configured: true}, nil, "MAX(-1,-2)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			arena, id, parsed := flowir.ParseScratchExpr(test.expression)
			if !parsed {
				t.Fatal("expression did not parse")
			}
			flowir.BindConstantArena(&arena, flowir.NewConstantCallBindings(test.functions, "common", test.policy, false, nil))
			value, known := flowir.EvalConstID(&arena, id, nil)
			if known != test.known || known && value != -1 {
				t.Fatalf("value=%d known=%v", value, known)
			}
		})
	}
}

func TestConstantEvaluationKeepsExactScalarNames(t *testing.T) {
	arena, id, parsed := flowir.ParseScratchExpr("x + X")
	if !parsed {
		t.Fatal("expression did not parse")
	}
	arena.NamePolicy = pkpolicy.NamePolicy{Configured: true, Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact}
	value, known := flowir.EvalConstID(&arena, id, map[string]int{"x": 2, "X": 3})
	if !known || value != 5 {
		t.Fatalf("value=%d known=%v", value, known)
	}
}
