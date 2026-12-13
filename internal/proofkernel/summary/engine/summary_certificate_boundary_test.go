package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func certificateCallArguments(name string, values ...int) (expr.ExprCertificate, expr.ExprNode) {
	nodes := make([]expr.ExprNode, 1, len(values)+2)
	args := make([]uint32, len(values))
	for index, value := range values {
		nodes = append(nodes, expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(value)})
		args[index] = uint32(index + 1)
	}
	nodes = append(nodes, expr.ExprNode{Kind: expr.ExprCall, Provenance: expr.BuiltinProvenance, Symbol: name, First: 0, Count: uint32(len(values))})
	return expr.ExprCertificate{Nodes: nodes, Args: args}, nodes[len(nodes)-1]
}

func TestCertificateArgumentsAcrossAuthenticatesNestedCallShape(t *testing.T) {
	left, leftCall := certificateCallArguments("F", 1, 2)
	right, rightCall := certificateCallArguments("F", 1, 2)
	if !sameCertificateArgumentsAcross(left, leftCall, right, rightCall) {
		t.Fatal("identical call arguments were not authenticated")
	}
	right.Nodes[2].Value = Constant(3)
	if sameCertificateArgumentsAcross(left, leftCall, right, rightCall) {
		t.Fatal("mutated nested argument was accepted")
	}
	right, rightCall = certificateCallArguments("F", 1, 2)
	right.Args = []uint32{1}
	if sameCertificateArgumentsAcross(left, leftCall, right, rightCall) {
		t.Fatal("truncated argument span was accepted")
	}
}

func TestSummaryCapabilityDependencyQueriesStayTargetSpecific(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G:1 + ARG"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(G:1)+(ARG)",
		ClaimDependencies: []uint64{1}, ClaimGlobalElementDependencies: []string{"$ARRAY:G:1"},
		ClaimPure: true, RequestCapability: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G,2")},
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name].Capability
	if !capability.CertifiesAnyFormalDependency() || capability.HasCertifiedGlobalDependency() || !capability.HasCertifiedGlobalElementDependency() {
		t.Fatalf("missing dependency capability: %#v", capability)
	}
	if !capability.CertifiesObservedDependency("ARG") || !capability.CertifiesObservedDependency("$ARRAY:G:1") ||
		capability.CertifiesObservedDependency("$ARRAY:G:2") {
		t.Fatal("dependency query crossed its authenticated target")
	}
	global := SummaryFunction{
		Name: "GLOBAL", Header: "@GLOBAL", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "G",
		ClaimGlobalDependencies: []string{"G"}, ClaimPure: true, RequestCapability: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G")},
	}
	globalCapability := VerifySummaryClaims([]SummaryFunction{global}, nil)[global.Name].Capability
	if !globalCapability.HasCertifiedGlobalDependency() || !globalCapability.CertifiesGlobalDependency("G") || globalCapability.CertifiesGlobalDependency("OTHER") {
		t.Fatal("global dependency query crossed its authenticated target")
	}
	var invalid *SummaryCapability
	if invalid.CertifiesAnyFormalDependency() || invalid.HasCertifiedGlobalDependency() || invalid.CertifiesObservedDependency("ARG") {
		t.Fatal("invalid capability exposed dependency facts")
	}
}

func TestSummaryAliasInvalidationDoesNotTreatCommandsAsMethods(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(X)", Parameters: []string{"X"}, RefParameters: []bool{true}}
	context := summaryPostContext{function: function}
	for _, test := range []struct {
		source string
		parsed bool
		want   bool
	}{
		{source: "ARRAYSORT(X)", parsed: true, want: false},
		{source: "ABS(X)", parsed: true, want: false},
		{source: "ARRAYSORT(ABS(X))", parsed: true, want: false},
		{source: "ARRAYSORT(", want: false},
	} {
		t.Run(test.source, func(t *testing.T) {
			var got bool
			parsed := withSourceExpression(test.source, func(expression summaryExprRef) bool {
				got = summaryExpressionMutatesAliasableStorage(expression, context)
				return true
			})
			if parsed != test.parsed {
				t.Fatalf("parsed = %v, want %v", parsed, test.parsed)
			}
			if got != test.want {
				t.Fatalf("summaryExpressionMutatesAliasableStorage(%q) = %v, want %v", test.source, got, test.want)
			}
		})
	}
}
