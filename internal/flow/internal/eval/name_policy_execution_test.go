package eval

import (
	"testing"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func exactTestPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact, Configured: true}
}

func TestStateReaderWrappersRetainIdentifierPolicy(t *testing.T) {
	policy := exactTestPolicy()
	base := MapStateView{Values: abstractEnv{"V": constant(1), "v": constant(2)}, NamePolicy: policy}
	for _, reader := range []flowstate.Reader{base, &RecordingStateReader{Source: base}, OverlayStateReader{Parent: base}, FactStateView{Interner: flowstate.NewFactInterner(), NamePolicy: policy}} {
		if got := flowstate.ReaderIdentifierPolicy(reader); got != policy {
			t.Fatalf("%T policy = %+v", reader, got)
		}
	}
	for _, source := range []string{"V", "v"} {
		operand := newOperandIR(source)
		got := EvalAbstractReaderID(operand.Arena, operand.Expression, base)
		if !got.IsConstant() || got.Min != base.Values[source].Min {
			t.Fatalf("%s read a different namespace: %+v", source, got)
		}
	}
}

func TestStateFactNamePreservesReservedFactSuffix(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
	for _, suffix := range []string{" ", "\t", "\u3000", "\u00a0"} {
		name := "$STATE:SPRITE:ICON" + suffix
		if got := flowvalue.StateFactName(policy, name); got != name {
			t.Errorf("StateFactName(%q) = %q, want suffix preserved", name, got)
		}
	}
}

func TestFormSourceReaderAcceptsExactPolicy(t *testing.T) {
	if !flowstate.FormTargetReaderSupported(MapStateView{Values: abstractEnv{}, NamePolicy: exactTestPolicy()}) {
		t.Fatal("exact namespace policy was rejected for source-bound FORM proof")
	}
}

func TestFormSourceReaderRejectsMissingPolicy(t *testing.T) {
	if flowstate.FormTargetReaderSupported(policylessEvalReader{}) {
		t.Fatal("map access invented a naming policy")
	}
}

type policylessEvalReader struct{}

func (policylessEvalReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchUnknown, Functions: pkpolicy.NameMatchUnknown, Labels: pkpolicy.NameMatchUnknown, Configured: true}
}
func (policylessEvalReader) LookupFact(flowstate.FactKey) (flowvalue.Value, bool) {
	return flowvalue.Value{}, false
}
func (policylessEvalReader) RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool) {}

func TestExactConditionRefinementKeepsDistinctVariables(t *testing.T) {
	operand := newOperandIR("v == 0")
	operand.Arena.NamePolicy = exactTestPolicy()
	values := abstractEnv{"V": constant(0), "v": constant(1)}
	if _, feasible := RefineConditionID(values, operand.Arena, operand.Expression, true); feasible {
		t.Fatal("map refinement read V instead of v")
	}
	interner := flowstate.NewFactInterner()
	interner.NamePolicy = exactTestPolicy()
	facts := flowstate.FactStateFromEnv(interner, values, flowstate.FactState{})
	factState := FactStateView{State: &facts, Interner: interner, NamePolicy: exactTestPolicy()}
	if _, feasible := RefineAbstractStateCondition(operand.Arena, operand.Expression, true, factState); feasible {
		t.Fatal("FactID refinement read V instead of v")
	}
	ir := newStatementIR(location{}, parseStatement("FOR v, 1, 2"))
	first, ok := ir.CachedOperands().At(0)
	if !ok {
		t.Fatal("missing FOR counter")
	}
	first.Arena.NamePolicy = exactTestPolicy()
	refined, feasible := RefineForEdgeIR(values, ir, true)
	if !feasible || refined["V"].Min != 0 || refined["v"].Min != 1 {
		t.Fatalf("map FOR refinement = %#v, %v", refined, feasible)
	}
}

func TestSymbolQueryLiteralNamesAreNotRuntimeNamespaceKeys(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
	reader := MapStateView{Values: abstractEnv{"$EXISTFUNCTION:Mixed": constant(1)}, NamePolicy: policy}
	if value, found := reader.LookupFact(flowstate.NewFactKey("$EXISTFUNCTION:Mixed")); !found || value.Min != 1 {
		t.Fatal("literal function name was folded")
	}
	if _, found := reader.LookupFact(flowstate.NewFactKey("$EXISTFUNCTION:MIXED")); found {
		t.Fatal("distinct literal name matched")
	}
}

func TestStateReaderWrappersRejectMixedIncompatiblePolicies(t *testing.T) {
	folded := MapStateView{NamePolicy: pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Configured: true}}
	exact := MapStateView{NamePolicy: exactTestPolicy()}
	if got := flowstate.CombinedReaderIdentifierPolicy([]flowstate.Reader{folded, exact}); got.ForSourceNamesSupported() {
		t.Fatal("mixed incompatible namespace policies were accepted")
	}
}
