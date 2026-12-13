package engine

import (
	"strings"
	"testing"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryPreservationTokenRequiresCompleteCallSafety(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if verification.Preservation.function != "SAFE" {
		t.Fatalf("missing preservation token: %#v", verification)
	}
	function.ClaimMayReturn = false
	if token := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"].Preservation; token.function != "" {
		t.Fatalf("incomplete control claim issued token: %#v", token)
	}
}

func TestSummaryPreservationQualifiedLocalFootprint(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		function string
		fact     string
		want     bool
	}{
		{name: "return preserves local", header: "@A", function: "RETURN", fact: "LOCAL@A", want: true},
		{name: "return preserves element", header: "@A", function: "RETURN", fact: "$ARRAY:LOCAL@A:1", want: true},
		{name: "local write", header: "@A", function: "LOCAL = 1\nRETURN", fact: "LOCAL@A", want: false},
		{name: "element write", header: "@A", function: "LOCAL:1 = 1\nRETURN", fact: "$ARRAY:LOCAL@A:0", want: false},
		{name: "loop target write", header: "@A", function: "FOR LOCAL, 0, 2\nNEXT\nRETURN", fact: "LOCAL@A", want: false},
		{name: "reset locals", header: "@A", function: "RESETDATA\nRETURN", fact: "LOCAL@A", want: false},
		{name: "parameter binding", header: "@A(ARG)", function: "RETURN", fact: "ARG@A", want: false},
		{name: "remote qualified write", header: "@A", function: "LOCAL@B = 1\nRETURN", fact: "LOCAL@A", want: true},
		{name: "nested call", header: "@A", function: "CALL B\nRETURN", fact: "LOCAL@A", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{Name: "A", Header: test.header, CFG: graph.CFGCertificate{}}
			for _, source := range strings.Split(test.function, "\n") {
				function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
			}
			program := compileSummaryProgram(function, nil, newSummaryExpressionCache(function.NamePolicy))
			token := summaryPreservationToken(function, summaryState{mayReturn: true}, SummaryCallSafetyFields, true, true, false, function, program, SummaryFunctionRevision(function))
			revision := token.SourceRevision()
			if got := token.PreservesScopedLocalFact(test.fact, revision); got != test.want {
				t.Fatalf("PreservesScopedLocalFact() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSummaryPreservationQualifiedLocalSeal(t *testing.T) {
	function := SummaryFunction{Name: "A", Header: "@A", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache(function.NamePolicy))
	token := summaryPreservationToken(function, summaryState{mayReturn: true}, SummaryCallSafetyFields, true, true, false, function, program, SummaryFunctionRevision(function))
	token.footprint = &summaryPreservationFootprint{scopedLocalUnknown: true}
	if token.PreservesScopedLocalFact("LOCAL@A", token.SourceRevision()) {
		t.Fatal("tampered scoped-local footprint was accepted")
	}
}

func TestSummaryPreservationQualifiedLocalExactOwner(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	function := SummaryFunction{Name: "a", Header: "@a", NamePolicy: policy, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "LOCAL = 1"}, {Source: "RETURN"}}}}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache(policy))
	token := summaryPreservationToken(function, summaryState{mayReturn: true}, SummaryCallSafetyFields, true, true, false, function, program, SummaryFunctionRevision(function))
	for fact, want := range map[string]bool{"LOCAL@A": false, "LOCAL@a": true} {
		if got := token.PreservesScopedLocalFact(fact, token.SourceRevision()); got != want {
			t.Fatalf("fact %q preserved=%t want=%t", fact, got, want)
		}
	}
}

func preservationSummaryFunction(name, source string) SummaryFunction {
	return SummaryFunction{
		Name: name, Header: "@" + name, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
}
