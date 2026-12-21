package engine

import (
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBranchReturnGateEvaluatesExactNumericActual(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"},
		ParameterTargets: []string{"ARG:0"}, RefParameters: []bool{false},
		RequestBranchReturn: true, ReturnDirective: "#FUNCTION",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "#FUNCTION"}, {Source: "IF ARG == 0"}, {Source: "RETURNF 1"},
			{Source: "ELSEIF ARG == 1"}, {Source: "RETURNF 2"}, {Source: "ELSE"},
			{Source: "RETURNF 3"}, {Source: "ENDIF"},
		}},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
	if verification.BranchReturn.Name() != "VALUE" {
		t.Fatal("branch return gate was not certified")
	}
	for _, actual := range []int{0, 1, 9} {
		got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(actual)})
		if !ok || got != Constant([]int{1, 2, 3}[actualOrDefault(actual)]) {
			t.Fatalf("actual %d: got=%+v ok=%v", actual, got, ok)
		}
	}
}

func actualOrDefault(value int) int {
	if value == 0 || value == 1 {
		return value
	}
	return 2
}

func TestBranchReturnGateRejectsIncompleteOrImpureBodies(t *testing.T) {
	base := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"},
		ParameterTargets: []string{"ARG:0"}, RefParameters: []bool{false},
		RequestBranchReturn: true, ReturnDirective: "#FUNCTION",
	}
	for name, body := range map[string][]string{
		"missing SIF continuation": {"SIF ARG", "RETURNF 1"},
		"unconditional return":     {"RETURNF 1"},
		"write after guard":        {"IF ARG", "RETURNF 1", "ENDIF", "ARG=1", "RETURNF 2"},
		"missing else":             {"IF ARG", "RETURNF 1", "ENDIF"},
		"assignment":               {"IF ARG", "VALUE = 1", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		"call":                     {"IF CHECK(ARG)", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
	} {
		t.Run(name, func(t *testing.T) {
			function := base
			for _, source := range body {
				function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
			}
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
			if verification.BranchReturn.Name() != "" {
				t.Fatalf("unexpected gate: %+v", verification.BranchReturn)
			}
		})
	}
	function := base
	for _, source := range []string{"IF ARG / 0", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"} {
		function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
	if verification.BranchReturn.Name() == "" {
		t.Fatal("safe branch syntax was rejected before exact evaluation")
	}
	if _, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(0)}); ok {
		t.Fatal("zero divisor was evaluated as a proven branch")
	}
}

func TestBranchReturnGateKeepsFormalArraySlotsDistinct(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG:1, ARG:0)", Parameters: []string{"ARG", "ARG"},
		ParameterTargets: []string{"ARG:1", "ARG:0"}, RefParameters: []bool{false, false},
		RequestBranchReturn: true,
		ReturnDirective:     "#FUNCTION",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "#FUNCTION"}, {Source: "IF ARG == 0"}, {Source: "RETURNF 1"},
			{Source: "ELSE"}, {Source: "RETURNF 2"}, {Source: "ENDIF"},
		}},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
	if verification.BranchReturn.Name() == "" {
		t.Fatal("formal slot branch was not certified")
	}
	if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(7), Constant(0)}); !ok || got != Constant(1) {
		t.Fatalf("ARG:0 actual not selected: %+v/%v", got, ok)
	}
	if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(0), Constant(7)}); !ok || got != Constant(2) {
		t.Fatalf("ARG:1 leaked into ARG:0: %+v/%v", got, ok)
	}
}

func TestBranchReturnGateReadsExactNonzeroFormalSlot(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG:1, ARG:0)", Parameters: []string{"ARG", "ARG"},
		ParameterTargets: []string{"ARG:1", "ARG:0"}, RefParameters: []bool{false, false},
		ParameterDefaults: []string{"", ""}, ParameterOptional: []bool{true, true},
		RequestBranchReturn: true, ReturnDirective: "#FUNCTION",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "#FUNCTION"}, {Source: "IF ARG:1 == 7"}, {Source: "RETURNF 1"},
			{Source: "ELSE"}, {Source: "RETURNF 2"}, {Source: "ENDIF"},
		}},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
	if verification.BranchReturn.Name() == "" {
		t.Fatal("nonzero formal slot branch was not certified")
	}
	if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(7), Constant(0)}); !ok || got != Constant(1) {
		t.Fatalf("ARG:1 was not read: %+v/%v", got, ok)
	}
	if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(0), Constant(7)}); !ok || got != Constant(2) {
		t.Fatalf("ARG:0 was mistaken for ARG:1: %+v/%v", got, ok)
	}
}

func TestBranchReturnGateSupportsExactDivisionAndShortCircuit(t *testing.T) {
	for name, condition := range map[string]string{
		"division":      "ARG / 2 > 1",
		"short-circuit": "ARG && 1",
	} {
		t.Run(name, func(t *testing.T) {
			function := SummaryFunction{
				Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"},
				ParameterTargets: []string{"ARG:0"}, RefParameters: []bool{false},
				RequestBranchReturn: true,
				ReturnDirective:     "#FUNCTION",
				CFG:                 graph.CFGCertificate{Nodes: []graph.Node{{Source: "#FUNCTION"}, {Source: "IF " + condition}, {Source: "RETURNF 1"}, {Source: "ELSE"}, {Source: "RETURNF 2"}, {Source: "ENDIF"}}},
			}
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
			if verification.BranchReturn.Name() == "" {
				t.Fatal("exact numeric condition was rejected")
			}
			if name == "division" {
				if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(4)}); !ok || got != Constant(1) {
					t.Fatalf("division branch: %+v/%v", got, ok)
				}
				if _, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(0)}); !ok {
					t.Fatal("zero dividend should be safe")
				}
			} else if got, ok := verification.BranchReturn.Evaluate([]value2.Value{Constant(0)}); !ok || got != Constant(2) {
				t.Fatalf("short circuit branch: %+v/%v", got, ok)
			}
		})
	}
}

func FuzzBranchReturnGateDoesNotPanic(f *testing.F) {
	f.Add("IF ARG\nRETURNF 1\nELSE\nRETURNF 2\nENDIF")
	f.Fuzz(func(t *testing.T, body string) {
		function := SummaryFunction{
			Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"},
			ParameterTargets: []string{"ARG:0"}, RefParameters: []bool{false},
			RequestBranchReturn: true, ReturnDirective: "#FUNCTION",
		}
		for _, source := range strings.Split(body, "\n") {
			function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
		}
		verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["VALUE"]
		_, _ = verification.BranchReturn.Evaluate([]value2.Value{Constant(0)})
	})
}
