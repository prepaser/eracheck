package flow

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSIFContinueRefinementUsesRuntimeNamePolicy(t *testing.T) {
	fold := pkpolicy.NamePolicy{
		Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold,
		Labels: pkpolicy.NameMatchFold, Configured: true,
	}
	exact := pkpolicy.NamePolicy{
		Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact,
		Labels: pkpolicy.NameMatchExact, Configured: true,
	}
	tests := []struct {
		name, source, want string
		policy             pkpolicy.NamePolicy
		ok                 bool
	}{
		{name: "folded names", source: "!inrange(i, 1, 4)", policy: fold, want: "I", ok: true},
		{name: "exact names", source: "!INRANGE(i, 1, 4)", policy: exact, want: "i", ok: true},
		{name: "exact builtin mismatch", source: "!inrange(i, 1, 4)", policy: exact, ok: false},
		{name: "unknown policy", source: "!INRANGE(i, 1, 4)", policy: pkpolicy.NamePolicy{Configured: true}, ok: false},
		{name: "malformed expression", source: "!INRANGE(i, 1, )", policy: fold, ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			condition := flowir.NewOperandIRIn(flowir.NewExprArena(), test.source)
			condition.Arena.NamePolicy = test.policy
			refinement, ok := sifContinueRefinement(condition, nil, test.policy)
			if ok != test.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, test.ok, refinement)
			}
			if test.ok && refinement.Name != test.want {
				t.Fatalf("name = %q, want %q", refinement.Name, test.want)
			}
		})
	}
}

func TestSIFContinueRefinementDoesNotAssumeShadowedBuiltin(t *testing.T) {
	condition := flowir.NewOperandIRIn(flowir.NewExprArena(), "!INRANGE(I, 1, 4)")
	flowir.BindConstantArena(condition.Arena, flowir.NewConstantCallBindings(
		map[string]flowir.Function{"INRANGE": {Expression: true, Definite: true}}, "", pkpolicy.NamePolicy{}, false, nil,
	))
	if _, ok := sifContinueRefinement(condition, nil, pkpolicy.NamePolicy{}); ok {
		t.Fatal("user-defined INRANGE was treated as the builtin range predicate")
	}
}
