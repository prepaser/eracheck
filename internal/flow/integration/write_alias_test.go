package integration

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestAbstractWriteFactUsesVariablePolicyForBuiltinAliases(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Configured: true}
	state := floweval.MapStateView{
		Values:     flowvalue.Env{"cflag": flowvalue.Constant(0), "$ARRAY:cflag:0": flowvalue.Constant(0)},
		NamePolicy: policy,
	}
	flowstate.SetAbstractWriteFact(state, "cflag", flowvalue.Constant(0))
	flowstate.SetAbstractWriteFact(state, "$ARRAY:cflag:0", flowvalue.Constant(1))
	if value, ok := state.LookupFact(flowstate.NewFactKey("cflag")); !ok || !value.IsConstant() || value.Min != 1 {
		t.Fatalf("exact ordinary scalar alias = %#v, %t", value, ok)
	}
	if value, ok := state.LookupFact(flowstate.NewFactKey("$ARRAY:cflag:0")); !ok || !value.IsConstant() || value.Min != 1 {
		t.Fatalf("exact ordinary zero alias = %#v, %t", value, ok)
	}
}

func TestAbstractWriteFactInvalidatesOrdinaryZeroAliases(t *testing.T) {
	tests := []struct {
		name   string
		write  string
		remove []string
		keep   []string
	}{
		{name: "scalar", write: "VALUE", keep: []string{"VALUE", "$ARRAY:VALUE:0", "$ARRAY:VALUE:1"}},
		{name: "zero element", write: "$ARRAY:VALUE:0", keep: []string{"VALUE", "$ARRAY:VALUE:0", "$ARRAY:VALUE:1"}},
		{name: "second element", write: "$ARRAY:VALUE:1", keep: []string{"VALUE", "$ARRAY:VALUE:0", "$ARRAY:VALUE:1"}},
		{name: "rank two zero", write: "$ARRAY:VALUE:0:0", remove: []string{"VALUE", "$ARRAY:VALUE:0"}, keep: []string{"$ARRAY:VALUE:0:0", "$ARRAY:VALUE:1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := floweval.MapStateAccess{
				"VALUE":            flowvalue.Constant(1),
				"$ARRAY:VALUE:0":   flowvalue.Constant(2),
				"$ARRAY:VALUE:1":   flowvalue.Constant(3),
				"$ARRAY:VALUE:0:0": flowvalue.Constant(4),
				"$ARRAY:VALUE:1:0": flowvalue.Constant(5),
			}
			flowstate.SetAbstractWriteFact(state, test.write, flowvalue.Constant(9))
			for _, name := range test.remove {
				if _, ok := state[name]; ok {
					t.Errorf("stale fact %q survived write %q", name, test.write)
				}
			}
			for _, name := range test.keep {
				if _, ok := state[name]; !ok {
					t.Errorf("fact %q was lost by write %q", name, test.write)
				}
			}
		})
	}
}

func TestInvalidateAbstractArrayFactsClearsScalarAlias(t *testing.T) {
	state := floweval.MapStateAccess{
		"VALUE":          flowvalue.Constant(1),
		"$ARRAY:VALUE:0": flowvalue.Constant(2),
		"$ARRAY:VALUE:1": flowvalue.Constant(3),
		"$ARRAY:OTHER:0": flowvalue.Constant(4),
	}
	flowstate.InvalidateAbstractArrayFacts(state, "$ARRAY:VALUE:")
	if len(state) != 1 {
		t.Fatalf("invalidated state = %#v", state)
	}
	if _, ok := state["$ARRAY:OTHER:0"]; !ok {
		t.Fatal("unrelated array fact was invalidated")
	}
}

func TestLookupAbstractWriteFactUsesExistingZeroAlias(t *testing.T) {
	state := floweval.MapStateAccess{"VALUE": flowvalue.Constant(1)}
	if got, ok := flowstate.LookupAbstractWriteFact(state, "$ARRAY:VALUE:0"); !ok || got != flowvalue.Constant(1) {
		t.Fatalf("array zero fallback = %#v, %t", got, ok)
	}
	state = floweval.MapStateAccess{"$ARRAY:VALUE:0": flowvalue.Constant(2)}
	if got, ok := flowstate.LookupAbstractWriteFact(state, "VALUE"); !ok || got != flowvalue.Constant(2) {
		t.Fatalf("scalar zero fallback = %#v, %t", got, ok)
	}
	state = floweval.MapStateAccess{"VALUE": flowvalue.Constant(1), "$ARRAY:VALUE:0": flowvalue.Constant(2)}
	if got, ok := flowstate.LookupAbstractWriteFact(state, "VALUE"); !ok || got != flowvalue.Constant(1) {
		t.Fatalf("exact scalar fact did not win = %#v, %t", got, ok)
	}
}
