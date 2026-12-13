package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func branchRefFunction(rank int, returnSource string) SummaryFunction {
	declaration := "#DIM REF OUT"
	if rank == 1 {
		declaration += ",0"
	} else {
		declaration += ",0,0"
	}
	return SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE)",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false}, Declarations: []string{declaration, "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE == 0"}, {Source: "RETURNF " + returnSource},
			{Source: "ELSE"}, {Source: "RETURNF " + returnSource}, {Source: "ENDIF"},
		}}, ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
}

func TestBranchReturnGateReadsExactReadonlyRefElement(t *testing.T) {
	verified := VerifySummaryClaims([]SummaryFunction{branchRefFunction(1, "OUT:0")}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("readonly rank-one REF branch was not certified")
	}
	if got, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(0)}, map[int]map[string]value.Value{0: {":0": Constant(7)}},
	); !ok || got != Constant(7) {
		t.Fatalf("selected REF element = %v/%v, want 7/true", got, ok)
	}
	if _, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(0)}, map[int]map[string]value.Value{0: {":1": Constant(9)}},
	); ok {
		t.Fatal("missing selected REF element was certified")
	}
}

func TestBranchReturnGateReadsReadonlyRankTwoRefElement(t *testing.T) {
	verified := VerifySummaryClaims([]SummaryFunction{branchRefFunction(2, "OUT:0:1")}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("readonly rank-two REF branch was not certified")
	}
	if got, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(1)}, map[int]map[string]value.Value{0: {":0:1": Constant(11)}},
	); !ok || got != Constant(11) {
		t.Fatalf("selected rank-two REF element = %v/%v, want 11/true", got, ok)
	}
}

func TestBranchReturnGateReadsSelectedElementAcrossDifferentReturns(t *testing.T) {
	function := branchRefFunction(1, "OUT:0")
	function.CFG = graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF CHOICE == 0"}, {Source: "RETURNF OUT:0"},
		{Source: "ELSE"}, {Source: "RETURNF OUT:1"}, {Source: "ENDIF"},
	}}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("different REF returns were not certified")
	}
	if got, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(0)}, map[int]map[string]value.Value{0: {":0": Constant(7)}},
	); !ok || got != Constant(7) {
		t.Fatalf("true branch REF element = %v/%v, want 7/true", got, ok)
	}
	if got, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(1)}, map[int]map[string]value.Value{0: {":1": Constant(9)}},
	); !ok || got != Constant(9) {
		t.Fatalf("false branch REF element = %v/%v, want 9/true", got, ok)
	}
}

func TestBranchReturnGateResolvesFormalRefCoordinate(t *testing.T) {
	function := branchRefFunction(1, "OUT:CHOICE")
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("formal REF coordinate was not certified")
	}
	if got, ok := verified.BranchReturn.EvaluateWithRefs(
		[]value.Value{Unknown(), Constant(0)}, map[int]map[string]value.Value{0: {":0": Constant(13)}},
	); !ok || got != Constant(13) {
		t.Fatalf("formal REF coordinate = %v/%v, want 13/true", got, ok)
	}
}

func TestBranchReturnGateSupportsSingleRefArithmetic(t *testing.T) {
	for _, test := range []struct {
		source string
		want   int
	}{
		{"OUT:0 + 1", 8},
		{"2 * OUT:0 - 1", 13},
	} {
		function := branchRefFunction(1, test.source)
		verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
		if verified.BranchReturn.Name() == "" {
			t.Fatalf("supported REF expression %q did not receive a gate", test.source)
		}
		got, ok := verified.BranchReturn.EvaluateWithRefs(
			[]value.Value{Unknown(), Constant(0)}, map[int]map[string]value.Value{0: {":0": Constant(7)}},
		)
		if !ok || got != Constant(test.want) {
			t.Fatalf("REF expression %q = %v/%v, want %d/true", test.source, got, ok, test.want)
		}
	}
}

func TestBranchReturnGateRejectsUnsupportedRefArithmeticAndAlias(t *testing.T) {
	for _, source := range []string{"OUT:0 + OUT:1", "OUT:INDEX + 1", "OUT:UNKNOWN", "OUT:(0 + 1)"} {
		function := branchRefFunction(1, source)
		verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
		if verified.BranchReturn.Name() != "" {
			t.Fatalf("unsupported REF expression %q received a gate", source)
		}
	}
}
