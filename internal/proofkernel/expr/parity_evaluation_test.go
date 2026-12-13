package expr

import "testing"

func TestERDVariableOperandSelectorsAreNotEvaluated(t *testing.T) {
	for _, name := range []string{"ERDNAME", "GETNUM"} {
		if got := BuiltinArgumentEvaluation(name, 0, 3, ArgumentEvaluationContext{Eager: 1}); got != ArgumentSkipped {
			t.Fatalf("%s first operand evaluation = %v, want skipped", name, got)
		}
		if got := BuiltinArgumentEvaluation(name, 1, 3, ArgumentEvaluationContext{Eager: 1}); got != ArgumentMustEvaluate {
			t.Fatalf("%s key/index evaluation = %v, want required", name, got)
		}
	}
	if got := BuiltinArgumentEvaluation("GETNUMB", 0, 2, ArgumentEvaluationContext{Eager: 1}); got != ArgumentMustEvaluate {
		t.Fatalf("GETNUMB first operand evaluation = %v, want required", got)
	}
}

func TestERDVariableOperandSelectorsAreExcludedFromReplay(t *testing.T) {
	for _, name := range []string{"ERDNAME", "GETNUM"} {
		node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: name, First: 0, Count: 3}
		args := []uint32{1, 2, 3}
		got := evaluatedCallArguments(ExprCertificate{}, node, args)
		if len(got) != 2 || got[0] != 3 || got[1] != 2 {
			t.Fatalf("%s replay arguments = %v, want [3 2]", name, got)
		}
	}
}
