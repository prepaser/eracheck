package cfg

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestReferencedAbstractFactsViewMatchesMaterializedSelection(t *testing.T) {
	shared := flowvalue.Env{
		"$FUNC:F": flowvalue.Constant(1), "$PUREFUNC:F": flowvalue.Constant(1),
		"$SUMMARY:F": flowvalue.StringConstant("ARG"), "$SUMMARYMETA:F": flowvalue.StringConstant("1"),
		"$FUNC:OTHER": flowvalue.Constant(2), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1),
		flowvalue.AbstractExistVarPrefix + "V": flowvalue.Constant(1), "GAMEBASE_DEFAULTCHARA": flowvalue.Constant(3),
	}
	refs := map[string]bool{"F": true, "GAMEBASE_DEFAULTCHARA": false, flowvalue.AbstractExistVarPrefix + "V": true}
	local := flowvalue.Env{flowvalue.AbstractCharacterArrayMetadataPrefix: flowvalue.Constant(7), "X": flowvalue.Constant(4)}
	context := flowvalue.Env{"$CONTEXT:FUNCTION": flowvalue.StringConstant("MAIN")}
	view := ReferencedAbstractFactsView(refs, local, shared, context)
	want := ReferencedAbstractFactsForNames(refs, local, shared)
	wantFacts := flowvalue.AbstractFacts(want)
	wantFacts["$CONTEXT:FUNCTION"] = flowvalue.StringConstant("MAIN")
	want = flowvalue.WithAbstractFacts(want, wantFacts)
	for _, name := range []string{"$FUNC:F", "$PUREFUNC:F", "$SUMMARY:F", "$SUMMARYMETA:F", "$FUNC:OTHER", flowvalue.AbstractEmueraEMProfileFact, flowvalue.AbstractExistVarPrefix + "V", "GAMEBASE_DEFAULTCHARA", flowvalue.AbstractCharacterArrayMetadataPrefix, "$CONTEXT:FUNCTION", "X"} {
		got, gotOK := flowvalue.AbstractLookup(view, name)
		expected, expectedOK := flowvalue.AbstractLookup(want, name)
		if gotOK != expectedOK || got != expected {
			t.Fatalf("%s = (%#v, %t), want (%#v, %t)", name, got, gotOK, expected, expectedOK)
		}
	}
	if _, ok := flowvalue.AbstractFacts(view)["$SUMMARY:F"]; !ok {
		t.Fatal("materialized view omitted the selected summary")
	}
}

func TestReferencedAbstractFactsViewPreservesExistingFactsWhenSelectionEmpty(t *testing.T) {
	local := flowvalue.WithAbstractFacts(flowvalue.Env{}, flowvalue.Env{"$CONTEXT:OLD": flowvalue.Constant(1)})
	view := ReferencedAbstractFactsView(nil, local, nil, flowvalue.Env{"$CONTEXT:FUNCTION": flowvalue.StringConstant("MAIN")})
	if value, ok := flowvalue.AbstractLookup(view, "$CONTEXT:OLD"); !ok || value != flowvalue.Constant(1) {
		t.Fatal("existing facts disappeared")
	}
	if _, ok := flowvalue.AbstractLookup(local, "$CONTEXT:FUNCTION"); ok {
		t.Fatal("selection modified the original facts")
	}
}
