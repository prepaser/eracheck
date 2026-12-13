package proof

import (
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestReferencedAbstractFactsSelectOnlyCalledFunctions(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("X = CALLED()")}
	facts := flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
	for _, prefix := range []string{"$FUNC:", "$PUREFUNC:", "$SUMMARY:", "$DISABLED:"} {
		facts[prefix+"CALLED"] = flowvalue.Constant(1)
		facts[prefix+"UNUSED"] = flowvalue.Constant(2)
	}

	selected := flowvalue.AbstractFacts(flowcfg.ReferencedAbstractFacts(nodes, nil, facts))
	for _, prefix := range []string{"$FUNC:", "$PUREFUNC:", "$SUMMARY:", "$DISABLED:"} {
		if got, ok := selected[prefix+"CALLED"]; !ok || got != flowvalue.Constant(1) {
			t.Fatalf("%sCALLED = %#v, %t", prefix, got, ok)
		}
		if _, ok := selected[prefix+"UNUSED"]; ok {
			t.Fatalf("%sUNUSED survived selection", prefix)
		}
	}
	if got, ok := selected[flowvalue.AbstractEmueraEMProfileFact]; !ok || got != flowvalue.Constant(1) {
		t.Fatalf("engine profile = %#v, %t", got, ok)
	}
}

func TestReferencedAbstractFactsSelectGameBaseOnlyWhenUsed(t *testing.T) {
	facts := flowvalue.Env{"GAMEBASE_DEFAULTCHARA": flowvalue.Constant(2)}
	unused := flowvalue.AbstractFacts(flowcfg.ReferencedAbstractFacts(
		[]flowcfg.Node{cfgPrivateProofNode("X = 1")}, nil, facts,
	))
	if _, ok := unused["GAMEBASE_DEFAULTCHARA"]; ok {
		t.Fatal("unused GameBase fact survived selection")
	}
	used := flowvalue.AbstractFacts(flowcfg.ReferencedAbstractFacts(
		[]flowcfg.Node{cfgPrivateProofNode("X = GAMEBASE_DEFAULTCHARA")}, nil, facts,
	))
	if got, ok := used["GAMEBASE_DEFAULTCHARA"]; !ok || got != flowvalue.Constant(2) {
		t.Fatalf("used GameBase fact = %#v, %t", got, ok)
	}
}

func TestReferencedAbstractFactsSelectOnlyLiteralExistVarTarget(t *testing.T) {
	facts := flowvalue.Env{
		flowvalue.AbstractEmueraEMProfileFact:      flowvalue.Constant(1),
		flowvalue.AbstractExistVarPrefix + "VALUE": flowvalue.Constant(1),
		flowvalue.AbstractExistVarPrefix + "OTHER": flowvalue.Constant(2),
	}
	nodes := []flowcfg.Node{cfgPrivateProofNode(`X = EXISTVAR("VALUE")`)}
	selected := flowvalue.AbstractFacts(flowcfg.ReferencedAbstractFacts(nodes, nil, facts))
	if got, ok := selected[flowvalue.AbstractExistVarPrefix+"VALUE"]; !ok || got != flowvalue.Constant(1) {
		t.Fatalf("VALUE fact = %#v, %t", got, ok)
	}
	if _, ok := selected[flowvalue.AbstractExistVarPrefix+"OTHER"]; ok {
		t.Fatal("unreferenced EXISTVAR fact survived selection")
	}
}
