package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBuildAppliesAuthenticatedConditionalTopology(t *testing.T) {
	nodes := []Node{
		{Command: "IF", ConstantKnown: true},
		{Command: "PRINTL"},
		{Command: "ELSE"},
		{Command: "PRINTL"},
		{Command: "ENDIF"},
		{Command: "RETURN"},
	}
	graph := Build(nodes, TopologyOptions{NamePolicy: policy.DefaultNamePolicy(), Profile: value.EngineCommon})
	reachable := graph.Reachable(nil)
	if reachable[1] || !reachable[3] || !reachable[5] {
		t.Fatalf("conditional reachability = %v", reachable)
	}
}

func TestBuildUsesFunctionAvailabilityForTryJump(t *testing.T) {
	nodes := []Node{{Command: "TRYJUMP", Target: "KNOWN"}, {Command: "PRINTL"}}
	graph := Build(nodes, TopologyOptions{
		NamePolicy: policy.DefaultNamePolicy(), Profile: value.EngineCommon,
		FunctionAvailability: func(name string) (bool, bool) { return name == "KNOWN", true },
	})
	reachable := graph.Reachable(nil)
	if reachable[1] {
		t.Fatalf("try-jump reachability = %v", reachable)
	}
}

func TestBuildTryCallAvailabilityPreservesCertainty(t *testing.T) {
	nodes := []Node{
		{Command: "TRYCCALL", Target: "MISSING"},
		{Command: "PRINTL"},
		{Command: "CATCH"},
		{Command: "PRINTL"},
		{Command: "ENDCATCH"},
		{Command: "PRINTL"},
	}
	for _, test := range []struct {
		name             string
		available        map[string]bool
		resolve          func(string) (bool, bool)
		success, failure bool
	}{
		{name: "map-uncertain", available: map[string]bool{"MISSING": false}, success: true, failure: true},
		{name: "callback-uncertain", resolve: func(string) (bool, bool) { return false, false }, success: true, failure: true},
		{name: "callback-missing", resolve: func(string) (bool, bool) { return false, true }, failure: true},
		{name: "callback-present", resolve: func(string) (bool, bool) { return true, true }, success: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			graph := Build(nodes, TopologyOptions{
				NamePolicy: policy.DefaultNamePolicy(), Profile: value.EngineCommon,
				Available: test.available, FunctionAvailability: test.resolve, Closed: true,
			})
			reachable := graph.Reachable(nil)
			if reachable[1] != test.success || reachable[3] != test.failure || !reachable[5] {
				t.Fatalf("try-call reachability = %v", reachable)
			}
		})
	}
}

func TestConditionalLabelsKeepPossiblePaths(t *testing.T) {
	options := TopologyOptions{NamePolicy: policy.DefaultNamePolicy(), Profile: value.EngineCommon}
	t.Run("optional", func(t *testing.T) {
		nodes := []Node{{Command: "TRYGOTO", Target: "TARGET"}, {Command: "RETURN"}, {Command: "PPIF"}, {Label: true, Name: "TARGET"}, {Command: "PPENDIF"}, {Command: "RETURN"}}
		reachable := Build(nodes, options).Reachable(nil)
		if !reachable[1] || !reachable[3] {
			t.Fatalf("reachability = %v", reachable)
		}
	})
	t.Run("alternatives", func(t *testing.T) {
		nodes := []Node{{Command: "GOTO", Target: "TARGET"}, {Command: "PPIF"}, {Label: true, Name: "TARGET"}, {Command: "RETURN"}, {Command: "PPELSE"}, {Label: true, Name: "TARGET"}, {Command: "RETURN"}, {Command: "PPENDIF"}}
		reachable := Build(nodes, options).Reachable(nil)
		if !reachable[2] || !reachable[5] {
			t.Fatalf("reachability = %v", reachable)
		}
	})
}

func TestUncertainLabelMayMatchAnyTarget(t *testing.T) {
	options := TopologyOptions{NamePolicy: policy.DefaultNamePolicy(), Profile: value.EngineCommon, Closed: true}
	for _, test := range []struct {
		nodes   []Node
		failure int
	}{
		{[]Node{{Command: "TRYGOTO", Target: "TARGET"}, {Command: "RETURN"}, {Label: true, Name: "OTHER", LabelUncertain: true}, {Command: "RETURN"}}, 1},
		{[]Node{{Command: "TRYCGOTO", Target: "TARGET"}, {Command: "RETURN"}, {Command: "CATCH"}, {Command: "RETURN"}, {Command: "ENDCATCH"}, {Label: true, Name: "OTHER", LabelUncertain: true}, {Command: "RETURN"}}, 1},
	} {
		reachable := Build(test.nodes, options).Reachable(nil)
		if !reachable[test.failure] || !reachable[len(test.nodes)-2] {
			t.Fatalf("reachability = %v", reachable)
		}
	}
}

func TestCaseConstructionRestructuresAllConstantTerms(t *testing.T) {
	for _, clause := range []string{"IS\t< 1/0", "IS<1/0", "0 ? 1/0 # 2", "0 && (1/0)", "1 || (1/0)"} {
		if !CaseConstructionLiteralFailure(clause, policy.NamePolicy{}, policy.SyntaxPolicy{}) {
			t.Errorf("missed construction failure: %q", clause)
		}
	}
	for _, clause := range []string{"IS < 1/USER_Z", "USER_Z/0", "0 ? 1/USER_Z # 2", "1 || (1/USER_Z)"} {
		if CaseConstructionLiteralFailure(clause, policy.NamePolicy{}, policy.SyntaxPolicy{}) {
			t.Errorf("runtime expression was treated as construction failure: %q", clause)
		}
	}
}

func TestCaseStringMatchRequiresAllClausesKnown(t *testing.T) {
	if _, known := CaseSelectLiteralStringMatch(`"a"`, `"a",USER_N`, policy.NamePolicy{}, policy.SyntaxPolicy{}); known {
		t.Fatal("unknown later clause was skipped")
	}
	if matched, known := CaseSelectLiteralStringMatch(`"a"`, `"a","b"`, policy.NamePolicy{}, policy.SyntaxPolicy{}); !known || !matched {
		t.Fatal("matching valid clauses were missed")
	}
}

func TestConditionalGotoOnlyReachesSelectedLabelsAndMissingHandler(t *testing.T) {
	nodes := []Node{
		{Command: "TRYCGOTOFORM", Operand: "P\\@ARG?ONE#TWO\\@X"},
		{Command: "RETURN"}, {Command: "CATCH"}, {Command: "RETURN"}, {Command: "ENDCATCH"},
		{Label: true, Name: "PONEX"}, {Command: "RETURN"},
		{Label: true, Name: "PTWOX"}, {Command: "RETURN"},
		{Label: true, Name: "OTHER"}, {Command: "RETURN"},
	}
	for _, missing := range []bool{false, true} {
		if missing {
			nodes[7].Name = "UNRELATED"
		}
		reached := Build(nodes, TopologyOptions{NamePolicy: policy.DefaultNamePolicy()}).Reachable(nil)
		if reached[1] || reached[3] != missing || !reached[5] || reached[7] == missing || reached[9] {
			t.Fatalf("missing=%t: %v", missing, reached)
		}
	}
}
