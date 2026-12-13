package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestConditionalFormattedCallSourceBinding(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct {
		skip, source string
		nonzero      bool
		want         bool
	}{
		{"0", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, true, true},
		{"0", `PRINTFORM \@USER_T?OK#{USER_F()}\@`, false, true},
		{"1", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, false, false},
		{"0", `PRINTFORM \@USER_T?{USER_F()}#{USER_F()}\@`, false, false},
		{"0", `PRINTFORM \@USER_T?{USER_F(1)}#OK\@`, false, false},
		{"0", `PRINTFORM \@`, false, false},
		{"1", `USER_S = \@USER_T?{USER_F()}#OK\@`, true, true},
		{"0", `USER_UNKNOWN = \@USER_T?{USER_F()}#OK\@`, false, false},
	} {
		t.Run(tc.skip+"/"+tc.source, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIMS USER_S", "SKIPDISP " + tc.skip, tc.source, "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing MAIN")
			}
			site := CallSiteWitness{Authority: authority, Profile: function.CFG.Profile, NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, FunctionIdentity: function.CFG.FunctionIdentity, Statement: tc.source, Source: "CALL USER_F()", Command: "CALL", Target: "USER_F"}
			for _, line := range function.SourceLines {
				if line.Source == tc.source {
					site.StatementID = line.ID
				}
			}
			name, nonzero, got := ConditionalFormattedCall(site)
			if got != tc.want || got && (name != "USER_T" || nonzero != tc.nonzero) {
				t.Fatalf("condition = %q, %v, %v; want %v", name, nonzero, got, tc.want)
			}
			if got {
				site.StatementID++
				if _, _, valid := ConditionalFormattedCall(site); valid {
					t.Fatal("changed statement occurrence authenticated")
				}
			}
		})
	}
}

func TestConditionalFormattedPredicateBinding(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	source := `USER_S = \@USER_T?{USER_F()}#OK\@`
	lines := []string{"@MAIN", "#DIM USER_T", "#DIMS USER_S", "USER_T=1", source, "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing MAIN")
	}
	site := CallSiteWitness{Authority: authority, Profile: function.CFG.Profile, NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, FunctionIdentity: function.CFG.FunctionIdentity, Statement: source, Source: "CALL USER_F()", Command: "CALL", Target: "USER_F"}
	for _, line := range function.SourceLines {
		if line.Source == source {
			site.StatementID = line.ID
		}
	}
	witness := RuntimeFactLineageWitness{CFG: function.CFG, Fact: "USER_T", Value: Constant(1)}
	for i, node := range function.CFG.Nodes {
		switch node.Source {
		case source:
			witness.Node = i
		case "USER_T=1":
			witness.Transitions = append(witness.Transitions, RuntimeFactTransition{Node: i, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: node.Source, Fact: "USER_T", Target: "USER_T", Value: Constant(1), NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: "USER_T", Source: "#DIM USER_T"}}}})
		default:
			witness.Transitions = append(witness.Transitions, RuntimeFactTransition{Node: i, Preserve: true})
		}
	}
	if !verifyConditionalFormattedPredicate(site, &witness) {
		t.Fatalf("valid predicate rejected: %+v", DiagnoseRuntimeFactLineage(witness))
	}
	for _, mutate := range []func(*RuntimeFactLineageWitness){
		func(w *RuntimeFactLineageWitness) { w.Value = Constant(0) },
		func(w *RuntimeFactLineageWitness) { w.Value = Constant(2) },
		func(w *RuntimeFactLineageWitness) { w.Fact = "OTHER" },
		func(w *RuntimeFactLineageWitness) { w.Node-- },
		func(w *RuntimeFactLineageWitness) { w.CFG.Profile = EngineEmuera1824 },
		func(w *RuntimeFactLineageWitness) {
			w.CFG.Nodes = append([]Node(nil), w.CFG.Nodes...)
			w.CFG.Nodes[w.Node].Source = `PRINTFORM \@USER_T?OK#{USER_F()}\@`
		},
	} {
		forged := witness
		mutate(&forged)
		if verifyConditionalFormattedPredicate(site, &forged) {
			t.Fatal("forged predicate authenticated")
		}
	}
}
