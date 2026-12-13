package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func branchOracleFunction() SummaryFunction {
	return SummaryFunction{
		Name: "CHOOSE", Header: "@CHOOSE(ARG)", Parameters: []string{"ARG"},
		ParameterTargets: []string{"ARG:0"}, RefParameters: []bool{false},
		Declarations: []string{"#DIM ARG"}, ReturnDirective: "#FUNCTION",
		RequestBranchReturn: true, RequestCapability: true, ClaimMayReturn: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "#FUNCTION"}, {Source: "IF ARG < 0"}, {Source: "RETURNF -ARG * 2"},
			{Source: "ELSEIF ARG == 0"}, {Source: "RETURNF 3"}, {Source: "ELSE"},
			{Source: "RETURNF ARG + 1"}, {Source: "ENDIF"},
		}},
	}
}

func TestBranchReturnMatchesConcreteInputs(t *testing.T) {
	verified := VerifySummaryClaims([]SummaryFunction{branchOracleFunction()}, nil)["CHOOSE"]
	if verified.BranchReturn.Name() != "CHOOSE" {
		t.Fatal("exhaustive numeric branch was not certified")
	}
	for actual := -32; actual <= 32; actual++ {
		want := actual + 1
		if actual < 0 {
			want = -actual * 2
		} else if actual == 0 {
			want = 3
		}
		value, ok := verified.BranchReturn.Evaluate([]value2.Value{Constant(actual)})
		if !ok || value != Constant(want) {
			t.Fatalf("input=%d: got=%+v valid=%v, want=%d", actual, value, ok, want)
		}
	}
	for _, actuals := range [][]value2.Value{nil, {Unknown()}, {Interval(0, 1)}, {String("0")}, {Constant(0), Constant(1)}} {
		if value, ok := verified.BranchReturn.Evaluate(actuals); ok {
			t.Fatalf("ambiguous or invalid actuals %v returned %v", actuals, value)
		}
	}
}

func TestBranchReturnCapabilityRejectsProgramMutation(t *testing.T) {
	for _, mutate := range []func(*SummaryFunction){
		func(f *SummaryFunction) {
			f.Parameters[0] = "OTHER"
			f.ParameterTargets[0] = "OTHER:0"
			f.Header = "@CHOOSE(OTHER)"
			f.Declarations[0] = "#DIM OTHER"
			f.CFG.Nodes[1].Source = "IF OTHER < 0"
			f.CFG.Nodes[2].Source = "RETURNF -OTHER * 2"
			f.CFG.Nodes[3].Source = "ELSEIF OTHER == 0"
			f.CFG.Nodes[6].Source = "RETURNF OTHER + 1"
		},
		func(f *SummaryFunction) { f.CFG.Nodes[2].Source = "RETURNF 4" },
	} {
		capability := VerifySummaryClaims([]SummaryFunction{branchOracleFunction()}, nil)["CHOOSE"].Capability
		if !capability.Valid() || capability.branchReturn.Name() != "CHOOSE" {
			t.Fatal("missing original branch capability")
		}
		other := branchOracleFunction()
		mutate(&other)
		capability.branchReturn = VerifySummaryClaims([]SummaryFunction{other}, nil)["CHOOSE"].BranchReturn
		if capability.branchReturn.Name() != "CHOOSE" {
			t.Fatal("missing replacement branch gate")
		}
		if capability.Valid() {
			t.Fatal("mutated branch program kept its capability")
		}
	}
}
