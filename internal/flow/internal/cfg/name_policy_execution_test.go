package cfg

import (
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestExactForRefinementKeepsDistinctFactVariables(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Configured: true}
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("FOR v, 1, 2"))
	first, ok := ir.CachedOperands().At(0)
	if !ok {
		t.Fatal("missing FOR counter")
	}
	first.Arena.NamePolicy = policy
	interner := flowstate.NewFactInterner()
	interner.NamePolicy = policy
	state := flowstate.FactStateFromEnv(interner, flowvalue.Env{"V": flowvalue.Constant(0), "v": flowvalue.Constant(1)}, flowstate.FactState{})
	refined, feasible := refineFactForEdge(state, interner, ir, true)
	if !feasible {
		t.Fatal("non-empty FOR was rejected")
	}
	view := floweval.FactStateView{State: &refined, Interner: interner, NamePolicy: policy}
	for name, want := range map[string]int{"V": 0, "v": 1} {
		value, present := view.LookupFact(flowstate.NewFactKey(name))
		if !present || !value.IsConstant() || value.Min != want {
			t.Fatalf("%s = %#v/%v, want %d", name, value, present, want)
		}
	}
}
