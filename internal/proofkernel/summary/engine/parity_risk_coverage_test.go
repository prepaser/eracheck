package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestRiskCoveragePureFormattedSummaryRequiresMatchingCallClaims(t *testing.T) {
	function := SummaryFunction{
		Name: "WRAP", Header: "@WRAP(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		StringReturn: true, ReturnDirective: "#FUNCTIONS",
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "#FUNCTIONS"}, {Source: `RETURNF @"%HELP(ARG)%"`}}},
		Calls: map[int][]SummaryCall{1: {{Target: "HELP"}}},
	}
	if targets, ok := summarySourceLiteralFormCallTargets(function); !ok || len(targets) != 1 || targets[0] != "HELP" {
		t.Fatalf("valid pure formatted summary = %#v/%v", targets, ok)
	}
	function.Calls = map[int][]SummaryCall{1: {{Target: "OTHER"}}}
	if _, ok := summarySourceLiteralFormCallTargets(function); ok {
		t.Fatal("mismatched source call claim was accepted")
	}
	function.Calls = map[int][]SummaryCall{1: {{Target: "HELP", Optional: true}}}
	if _, ok := summarySourceLiteralFormCallTargets(function); ok {
		t.Fatal("optional source call claim was accepted as a pure wrapper")
	}
}

func TestRiskCoveragePureFormattedSummaryRejectsEvaluatedNestedFormat(t *testing.T) {
	function := SummaryFunction{
		Name: "WRAP", Header: "@WRAP(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		StringReturn: true, ReturnDirective: "#FUNCTIONS",
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "#FUNCTIONS"}, {Source: `RETURNF @"%HELP(@"%NEST(ARG)%")%"`}}},
		Calls: map[int][]SummaryCall{1: {{Target: "HELP"}}},
	}
	if _, ok := summarySourceLiteralFormCallTargets(function); ok {
		t.Fatal("evaluated nested formatted expression was accepted")
	}
}

func TestRiskCoverageNormalCompletionInputAndDeclarationGuards(t *testing.T) {
	function := normalCompletionFunction("F", []string{"#DIM ARG"}, []string{"RETURNF ARG"})
	function.Parameters, function.ParameterTargets = []string{"ARG"}, []string{"ARG"}
	function.RefParameters = []bool{false}
	info, ok := normalCompletionParameterInfoFor(function)
	if !ok || len(info.kinds) != 1 || info.kinds[0] != value.IntegerValue {
		t.Fatalf("valid parameter declaration = %#v/%v", info, ok)
	}
	for _, declaration := range []string{"#DIM CONST ARG", "#DIM REF ARG"} {
		candidate := function
		normalCompletionSetDeclarations(&candidate, []string{declaration})
		if _, ok := normalCompletionParameterInfoFor(candidate); ok {
			t.Fatalf("unsafe declaration %q was accepted", declaration)
		}
	}
	constant, ok := normalCompletionConstantExpressionWithPolicy("LIMIT + 1", map[string]int{"LIMIT": 2}, defaultNamePolicy())
	if !ok || constant != 3 {
		t.Fatalf("constant expression = %d/%v", constant, ok)
	}
	if _, ok := normalCompletionConstantExpressionWithPolicy("UNKNOWN + 1", map[string]int{}, defaultNamePolicy()); ok {
		t.Fatal("unknown constant expression was accepted")
	}
	arena := newSummaryExpressionCache()
	expression, ok := arena.parse("ARG + 1")
	if !ok {
		t.Fatal("input expression did not parse")
	}
	names := map[string]bool{}
	if !normalCompletionInputNames(expression, names) || !names["ARG"] {
		t.Fatalf("input names = %#v", names)
	}
	if normalCompletionInputNames(summaryExprRef{}, names) {
		t.Fatal("invalid input expression was accepted")
	}
}
