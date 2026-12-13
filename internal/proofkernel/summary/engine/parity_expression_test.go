package engine

import (
	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const testMapStateM = "$STATE:MAP:m"

func TestVerifyRejectsStatefulCallBeforeSummaryDependency(t *testing.T) {
	read := applicationCapability(t, SummaryFunction{
		Name: "READ", Header: "@READ", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "G",
		ClaimGlobalDependencies: []string{"G"}, ClaimPure: true, GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration(globalERHOne, "#DIM G"),
		},
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprCall, Provenance: expr.BuiltinProvenance, Symbol: "MUTATE"},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "READ"},
			{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "G", Value: Constant(7), Auth: "g", Present: true},
			{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2},
		},
		Root: 4, Source: "MUTATE()+READ()", Facts: factMap{"G": {Value: Constant(7), Auth: "g"}},
		Contracts: map[string]contracts.Contract{"MUTATE": {
			Result: contracts.ResultExact, Minimum: 1, Maximum: 1, MinArity: 0, MaxArity: 0,
			ResultMinArity: 0, ResultMaxArity: 0, ArgumentPolicy: "eager", Effect: "engine", Disposition: "modeled",
		}}, Summaries: summaryApplicationFacts{"READ": read},
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("summary dependency after stateful call was accepted")
	}
}

func TestVerifyRejectsSummaryDependencyAfterArgumentMutation(t *testing.T) {
	read := applicationCapability(t, SummaryFunction{
		Name: "READ", Header: "@READ(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "G",
		ClaimGlobalDependencies: []string{"G"}, ClaimPure: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G")},
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprCall, Provenance: expr.BuiltinProvenance, Symbol: "MUTATE"},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "READ", First: 0, Count: 1},
		},
		Args: []uint32{1}, Root: 2, Source: "READ(MUTATE())", Facts: factMap{"G": {Value: Constant(7), Auth: "g"}},
		Contracts: map[string]contracts.Contract{"MUTATE": {
			Result: contracts.ResultExact, Minimum: 1, Maximum: 1, MinArity: 0, MaxArity: 0,
			ResultMinArity: 0, ResultMaxArity: 0, ArgumentPolicy: "eager", Effect: "engine", Disposition: "modeled",
		}}, Summaries: summaryApplicationFacts{"READ": read},
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("summary dependency reused a pre-mutation fact from an argument")
	}
}

func TestVerifySummaryAndResourceCalls(t *testing.T) {
	facts := factMap{"$SUMMARY:F": {Value: Constant(1), Auth: "generation"}}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(7)},
			{Kind: expr.ExprFact, Provenance: expr.ImmutableFactProvenance, Symbol: "$SUMMARY:F", Value: Constant(1), Auth: "generation", Present: true},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Left: 1, Right: 2},
		},
		Root: 3, Facts: facts,
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("bare summary fact authorized arbitrary expansion")
	}
	certificate.Summaries = summaryApplicationFacts{"F": applicationCapability(t, SummaryFunction{
		Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 7"}}},
		ClaimReturn: Constant(7), ClaimPure: true, ClaimMayReturn: true,
	})}
	if got, ok := Verify(certificate); !ok || got != Constant(7) {
		t.Fatalf("summary call = %#v, %v", got, ok)
	}
	certificate.Nodes = []expr.ExprNode{
		{},
		{Kind: expr.ExprString, Provenance: expr.LiteralProvenance, Symbol: "m"},
		{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: testMapStateM, Value: Constant(0), Auth: "absent", Present: true},
		{Kind: expr.ExprCall, Provenance: expr.BuiltinProvenance, Symbol: "MAP_CREATE", Count: 1, Left: 2},
	}
	certificate.Args = []uint32{1}
	certificate.Root = 3
	certificate.Facts = factMap{testMapStateM: {Value: Constant(0), Auth: "absent"}}
	certificate.Contracts = map[string]contracts.Contract{
		"MAP_CREATE": {Disposition: "modeled", MinArity: 1, MaxArity: 1, Result: contracts.ResultBounded, Effect: "map", ResourceFamily: "map", Transfer: "resource-create"},
	}
	if got, ok := Verify(certificate); !ok || got != Constant(1) {
		t.Fatalf("resource call = %#v, %v", got, ok)
	}
	certificate.Nodes = append(certificate.Nodes, expr.ExprNode{Kind: expr.ExprUnary, Symbol: "-", Left: 3})
	certificate.Root = 4
	if _, ok := Verify(certificate); ok {
		t.Fatal("unary minus accepted a stateful operand that the runtime evaluates twice")
	}
}

func TestSummaryCallCanOverrideBuiltinContract(t *testing.T) {
	bundle := applicationCapability(t, SummaryFunction{
		Name: "MAP_HAS", Header: "@MAP_HAS", Profile: value.EngineCommon,
		CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 7"}}},
		ClaimReturn: Constant(7), ClaimMayReturn: true,
	})
	certificate := expr.ExprCertificate{
		Nodes:     []expr.ExprNode{{}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "MAP_HAS"}},
		Root:      1,
		Contracts: contracts.VerifierContracts,
		Profile:   value.EngineCommon,
		Summaries: summaryApplicationFacts{"MAP_HAS": bundle},
	}
	if got, ok := Verify(certificate); !ok || got != Constant(7) {
		t.Fatalf("user summary override = %#v, %v", got, ok)
	}
}
