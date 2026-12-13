package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeFormattedIncrementUsesSourceAuthority(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, source := range []string{`USER_R=STRLENS(@"{USER_N++}")`, `USER_R=REGEXPMATCH("x",@"{USER_N++}")`} {
		t.Run(source, func(t *testing.T) {
			authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", source, "RETURN"}, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM,
				Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}}}
			valid := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_N", Target: "USER_N", Previous: Constant(0), Value: Constant(1),
				NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if !VerifyRuntimeFact(valid) {
				left, right, op, assigned := summarySourceAssignmentParts(source)
				method, args, parsed := sourceFormattedIncrementCall(right, policy, statement.SyntaxPolicy)
				matched, verified := verifyRuntimeFormattedIncrement(valid, statement)
				_, bound := nestedIncrementSourceAuthenticated(valid, "USER_R")
				contract, exists := verifierContractForCall(method, VerifierMethodKind, statement.Profile, len(args))
				t.Fatalf("source-authenticated increment rejected: assignment=%q/%q/%q/%t call=%q/%v/%t handler=%t/%t bound=%t contract=%+v/%t", left, right, op, assigned, method, args, parsed, matched, verified, bound, contract, exists)
			}
			for name, mutate := range map[string]func(*RuntimeFactWitness){
				"wrong value":      func(w *RuntimeFactWitness) { w.Value = Constant(2) },
				"wrong target":     func(w *RuntimeFactWitness) { w.Target = "OTHER" },
				"foreign owner":    func(w *RuntimeFactWitness) { w.FunctionOwner = "OTHER" },
				"missing shadow":   func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.FunctionShadowAuthority = nil },
				"reference target": func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.Declarations[0].Source = "#DIM REF USER_N" },
				"unbound source": func(w *RuntimeFactWitness) {
					w.Source = `USER_R=STRLENS(@"{--USER_N}")`
					w.NestedIncrement.Statement.Source = w.Source
				},
			} {
				t.Run(name, func(t *testing.T) {
					candidate := valid
					copyStatement := statement
					copyStatement.Declarations = append([]MutationDeclaration(nil), statement.Declarations...)
					candidate.NestedIncrement = &RuntimeNestedIncrementWitness{Statement: copyStatement}
					mutate(&candidate)
					if VerifyRuntimeFact(candidate) {
						t.Fatal("invalid increment accepted")
					}
				})
			}
		})
	}
}

func TestRuntimeFormattedIncrementAcrossBranch(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_R=STRLENS(@"{USER_N++}")`
	lines := []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", "USER_N=0", source, "IF USER_N==1", "ENDIF", "PRINTV 1/USER_N", "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	declarations := []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow, Declarations: declarations}
	w := RuntimeFactLineageWitness{CFG: function.CFG, Fact: "USER_N", Value: Constant(1)}
	for i, node := range function.CFG.Nodes {
		switch node.Source {
		case "USER_N=0":
			w.Transitions = append(w.Transitions, RuntimeFactTransition{Node: i, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: node.Source, Fact: "USER_N", Target: "USER_N", Value: Constant(0), NamePolicy: policy, Declarations: declarations}})
		case source:
			w.Transitions = append(w.Transitions, RuntimeFactTransition{Node: i, Witness: RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_N", Target: "USER_N", Previous: Constant(0), Value: Constant(1), NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}})
		case "PRINTV 1/USER_N":
			w.Node = i
		default:
			w.Transitions = append(w.Transitions, runtimeFactPreserve(i))
		}
	}
	if w.Node == 0 || !VerifyRuntimeFactLineage(w) {
		t.Fatalf("formatted increment lineage rejected: %+v nodes=%+v", DiagnoseRuntimeFactLineage(w), function.CFG.Nodes)
	}
	w.Value = Constant(0)
	if VerifyRuntimeFactLineage(w) {
		t.Fatal("stale zero accepted after formatted increment")
	}
}
