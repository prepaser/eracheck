package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeMethodResult(t *testing.T) {
	for _, test := range []struct {
		source, fact string
		value        Value
		want         bool
	}{
		{"ABS 0", "RESULT", Constant(0), true},
		{"ABS 1", "RESULT", Constant(1), true},
		{"ABS 1", "RESULT", Constant(0), false},
		{"SIGN 0", "RESULT", Constant(0), true},
		{"ABS USER_X", "RESULT", Constant(0), false},
		{"TOSTR 1", "RESULTS", String("1"), true},
		{"POWER USER_X,2,2", "RESULT", Constant(4), false},
		{"USER_X=ABS(1)", "RESULT", Constant(1), false},
	} {
		w := RuntimeFactWitness{Kind: RuntimeFactMethodResult, Source: test.source, Fact: test.fact, Value: test.value, Profile: EngineEmueraEM, NamePolicy: NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}}
		if got := VerifyRuntimeFact(w); got != test.want {
			t.Errorf("%s %s: got %v, want %v", test.source, test.fact, got, test.want)
		}
	}
}

func TestMethodResultLineageUsesOuterProfile(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	base, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "RESULT=0", "OUTPUTLOG", "IF RESULT==1", "RETURN", "ENDIF", "RETURN"}, nil)
	for _, profile := range []EngineProfile{EngineEmueraEM, EngineEmuera1824, EngineCommon} {
		authority := engine.NewCFGAuthority(base.Context(), nil, profile)
		function, ok := engine.CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("source function missing")
		}
		assignment, method, query := -1, -1, -1
		for at, node := range function.CFG.Nodes {
			switch node.Source {
			case "RESULT=0":
				assignment = at
			case "OUTPUTLOG":
				method = at
			case "IF RESULT==1":
				query = at
			}
		}
		witness := RuntimeFactLineageWitness{
			CFG: function.CFG, Node: query, Fact: "RESULT", Value: Constant(1),
			Transitions: []RuntimeFactTransition{
				{Node: assignment, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "RESULT=0", Fact: "RESULT", Target: "RESULT", Value: Constant(0), NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy}},
				{Node: method, Witness: RuntimeFactWitness{Kind: RuntimeFactMethodResult, Source: "OUTPUTLOG", Fact: "RESULT", Value: Constant(1), Previous: Constant(0), Profile: EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy}},
			},
		}
		if got := VerifyRuntimeFactLineage(witness); got != (profile == EngineEmueraEM) {
			t.Fatalf("outer profile %d accepted embedded EM result = %t", profile, got)
		}
	}
}
