package proof

import (
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
)

func caseCanMatchInterval(clauses []flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	ranges, known := knownCaseRanges(clauses)
	if !known || !selected.Known() {
		return false, false
	}
	for _, r := range ranges {
		if r.Min <= r.Max && caseRangesOverlap(r, flowcfg.CaseRange{Min: selected.Min, Max: selected.Max}) {
			return true, true
		}
	}
	return false, true
}

func TestCaseCanMatchInterval(t *testing.T) {
	selected := flowvalue.Interval(1, 3)
	cases := map[string]bool{
		"CASE IS < 1": false, "CASE IS <= 1": true, "CASE IS > 3": false,
		"CASE IS >= 3": true, "CASE IS == 2": true, "CASE IS != 2": true,
		"CASE 4, 5": false, "CASE 0, 2": true,
	}
	for source, want := range cases {
		clauses := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source)).CachedCaseClauses()
		got, known := caseCanMatchInterval(clauses, selected)
		if !known || got != want {
			t.Errorf("%s = (%v, %v), want %v", source, got, known, want)
		}
	}
}

func TestPropagateAbstractCFG(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("X = 1"), cfgPrivateProofNode("X = X + 2"), cfgPrivateProofNode("PRINTL X")}
	edges := []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet(2), {}}
	in := propagateAbstractCFG(nodes, edges, nil)
	if value := in[2]["X"]; !value.IsConstant() || value.Min != 3 {
		t.Fatalf("%+v", in[2])
	}
	branch := []flowcfg.Node{cfgPrivateProofNode("X = 1"), cfgPrivateProofNode("X = 3"), cfgPrivateProofNode("PRINTL X")}
	join := propagateAbstractCFG(branch, []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1, 2), flowgraph.NewCFGEdgeSet(2), {}}, nil)
	if value := join[2]["X"]; !value.Known() || value.Min != 1 || value.Max != 3 {
		t.Fatalf("%+v", join[2])
	}
}

func TestOptionalFallbackCauseMustBeExclusive(t *testing.T) {
	optional := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseOptionalFallback}
	branch := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseBranch}
	if !onlyOptionalFallbackCauses([]pkclaims.UnreachableCause{optional, optional}) {
		t.Fatal("homogeneous fallback causes were rejected")
	}
	for _, causes := range [][]pkclaims.UnreachableCause{nil, {optional, branch}, {branch}} {
		if onlyOptionalFallbackCauses(causes) {
			t.Fatalf("non-exclusive causes were accepted: %#v", causes)
		}
	}
}

func TestEmptyCaseSuppressionRequiresCompleteExclusiveCause(t *testing.T) {
	empty := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseEmptyCase}
	branch := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseBranch}
	if !redundantEmptyCaseRegion(pkclaims.UnreachableWitness{Causes: []pkclaims.UnreachableCause{empty, empty}, EmptyCaseComplete: true}) {
		t.Fatal("complete homogeneous empty CASE region was rejected")
	}
	for _, witness := range []pkclaims.UnreachableWitness{{}, {Causes: []pkclaims.UnreachableCause{empty}}, {Causes: []pkclaims.UnreachableCause{empty, branch}, EmptyCaseComplete: true}} {
		if redundantEmptyCaseRegion(witness) {
			t.Fatalf("unsafe empty CASE suppression was accepted: %#v", witness)
		}
	}
}
