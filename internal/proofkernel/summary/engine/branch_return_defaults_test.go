package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func branchDefaultFunction(header string, parameters []string, body []string) SummaryFunction {
	declarations := make([]string, 0, len(parameters))
	for _, parameter := range parameters {
		declarations = append(declarations, "#DIM "+parameter)
	}
	nodes := []graph.Node{{Source: "#FUNCTION"}}
	for _, source := range body {
		nodes = append(nodes, graph.Node{Source: source})
	}
	return SummaryFunction{
		Name: "F", Header: header, Parameters: parameters,
		RefParameters: make([]bool, len(parameters)), Declarations: declarations,
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true, RequestCapability: true,
		CFG: graph.CFGCertificate{Nodes: nodes},
	}
}

func TestBranchReturnFillsTrailingExplicitConstantDefaults(t *testing.T) {
	function := branchDefaultFunction("@F(LEFT = 3, RIGHT = 4)", []string{"LEFT", "RIGHT"}, []string{
		"IF LEFT == 3", "RETURNF RIGHT", "ELSE", "RETURNF 0", "ENDIF",
	})
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("branch return with explicit defaults was not certified")
	}
	for _, test := range []struct {
		name   string
		actual []value2.Value
		want   value2.Value
	}{
		{"all defaults", nil, Constant(4)},
		{"one default", []value2.Value{Constant(3)}, Constant(4)},
		{"explicit", []value2.Value{Constant(3), Constant(9)}, Constant(9)},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := verified.BranchReturn.Evaluate(test.actual)
			if !ok || got != test.want {
				t.Fatalf("actual=%v: got=%v/%v, want=%v/true", test.actual, got, ok, test.want)
			}
		})
	}
	bundle := SummaryCallCapability{Capability: verified.Capability, Revision: SummaryFunctionRevision(function)}
	if actuals, ok := bundle.BranchReturnActuals(nil); !ok || len(actuals) != 2 || actuals[0] != Constant(3) || actuals[1] != Constant(4) {
		t.Fatalf("normalized actuals=%v/%v", actuals, ok)
	}
}

func TestBranchReturnDoesNotSynthesizeMandatoryRefActual(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE = 1)", Parameters: []string{"OUT", "CHOICE"},
		ParameterTargets: []string{"OUT:0", "CHOICE:0"}, RefParameters: []bool{true, false},
		Declarations: []string{"#DIM REF OUT,0", "#DIM CHOICE"}, ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "#FUNCTION"}, {Source: "IF CHOICE"}, {Source: "RETURNF OUT:0"}, {Source: "ELSE"}, {Source: "RETURNF OUT:0"}, {Source: "ENDIF"}}},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verified.BranchReturn.Name() != "F" {
		t.Fatal("mandatory REF branch return was not certified")
	}
	if _, ok := verified.BranchReturn.EvaluateWithRefs(nil, map[int]map[string]value2.Value{0: {":0": Constant(5)}}); ok {
		t.Fatal("mandatory REF actual was synthesized")
	}
	if _, ok := verified.BranchReturn.EvaluateWithRefs([]value2.Value{Unknown()}, map[int]map[string]value2.Value{0: {":0": Constant(5)}}); !ok {
		t.Fatal("explicit REF actual was rejected")
	}
}

func TestBranchReturnRejectsDynamicOrStringDefaults(t *testing.T) {
	for _, header := range []string{"@F(VALUE = RAND:2)", "@F(VALUE = \"text\")"} {
		function := branchDefaultFunction(header, []string{"VALUE"}, []string{
			"IF VALUE", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF",
		})
		verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
		if verified.BranchReturn.Name() == "" {
			t.Fatalf("explicit call gate was rejected for unsupported default %q", header)
		}
		if _, ok := verified.BranchReturn.Evaluate([]value2.Value{Constant(1)}); !ok {
			t.Fatalf("explicit call failed for unsupported default %q", header)
		}
		if _, ok := verified.BranchReturn.Evaluate(nil); ok {
			t.Fatalf("unsupported default %q was synthesized", header)
		}
	}
}

func TestBranchReturnDefaultMutationInvalidatesCapability(t *testing.T) {
	function := branchDefaultFunction("@F(VALUE = 3)", []string{"VALUE"}, []string{
		"IF VALUE", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF",
	})
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	capability := verified.Capability
	if capability == nil || !capability.Valid() || capability.branchReturn.Name() == "" {
		t.Fatal("missing default branch capability")
	}
	other := branchDefaultFunction("@F(VALUE = 4)", []string{"VALUE"}, []string{
		"IF VALUE", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF",
	})
	capability.branchReturn = VerifySummaryClaims([]SummaryFunction{other}, nil)["F"].BranchReturn
	if capability.Valid() {
		t.Fatal("mutated default retained capability")
	}
}
