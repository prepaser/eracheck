package graph_test

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type reader []source.Line

func (r reader) FileCount() int                   { return 1 }
func (r reader) FileIdentity(int) string          { return "MAIN.ERB" }
func (r reader) FileLineCount(int) int            { return len(r) }
func (r reader) FileLine(_, line int) source.Line { return r[line] }

func TestAvailabilityCacheInvalidatedByRelease(t *testing.T) {
	catalog := source.CompileDeclarations(reader{{ID: 1, Text: "@KNOWN", Active: true}})
	context := graph.NewContext(catalog)
	authority := graph.NewCFGAuthority(context, policy.DefaultSyntaxPolicy(), value.EngineCommon)
	again := graph.NewCFGAuthority(context, policy.DefaultSyntaxPolicy(), value.EngineCommon)
	if authority != again {
		t.Fatal("availability was not cached")
	}
	if available, known := authority.Resolve(policy.NameFunctions, "KNOWN"); !known || !available {
		t.Fatalf("available = %v, known = %v", available, known)
	}
	context.Release()
	if _, known := authority.Resolve(policy.NameFunctions, "KNOWN"); known {
		t.Fatal("released authority resolved a function")
	}
	if authority.FunctionAvailability() == nil {
		t.Fatal("invalid authority became unrestricted")
	}
}

func TestTopologyProofBindsNodesAndReturnFacts(t *testing.T) {
	input := graph.TopologyInput{
		Nodes: []cfg.Node{{Source: "RETURN", Command: "RETURN"}, {}}, SourceCount: 1,
		NamePolicy: policy.DefaultNamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy(),
		NodeNonReturning: []bool{true, false},
	}
	proof := summaryauth.IssueCFGTopologyProof(input.Digest())
	compiled := graph.BuildTopology(input)
	if compiled == nil {
		t.Fatal("valid proof rejected")
	}
	reachable := compiled.Reachable(nil)
	if len(reachable) != 2 || !reachable[0] || reachable[1] {
		t.Fatalf("reachable = %v", reachable)
	}
	verified, ok := graph.NewVerifiedCFG(input, proof, make([]expr.ExprCertificate, 2), nil)
	if !ok || !verified.Valid() || len(verified.Nodes) != 1 {
		t.Fatal("valid source projection rejected")
	}
	verified.Nodes[0].Source = "GOTO LABEL"
	if verified.Valid() {
		t.Fatal("modified source projection accepted")
	}
	input.NodeNonReturning[0] = false
	if _, ok := graph.NewVerifiedCFG(input, proof, make([]expr.ExprCertificate, 2), nil); ok {
		t.Fatal("modified return fact accepted")
	}
}

type testBinding struct{ digest [32]byte }

func (b testBinding) CallProof() evidence.SummaryCallProof { return evidence.SummaryCallProof{} }
func (b testBinding) BindingDigest() [32]byte              { return b.digest }
func (b testBinding) EqualSummaryBinding(other graph.SummaryBinding) bool {
	v, ok := other.(testBinding)
	return ok && b == v
}

func TestSummaryBindingsAuthorizationRejectsChanges(t *testing.T) {
	catalog := source.CompileDeclarations(reader{{ID: 1, Text: "@KNOWN", Active: true}})
	context := graph.NewContext(catalog)
	defer context.Release()
	base := graph.NewCFGAuthority(context, policy.DefaultSyntaxPolicy(), value.EngineCommon)
	bindings := map[string]graph.SummaryBinding{"KNOWN": testBinding{digest: [32]byte{1}}}
	auth := summaryauth.IssueCFGBindingsAuthorization(graph.SummaryBindingsDigest(base, bindings))
	if !graph.BindCalls(base, nil, nil, bindings, auth).Valid() {
		t.Fatal("valid bindings rejected")
	}
	bindings["KNOWN"] = testBinding{digest: [32]byte{2}}
	if graph.BindCalls(base, nil, nil, bindings, auth).Valid() {
		t.Fatal("modified bindings accepted")
	}
}

func TestCFGAuthenticatesControlFlowFromSource(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "RETURN", Command: "PRINT"},
		{Source: "PRINTL unreachable", Command: "RESTART"},
	}}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 2 || reachable[1] {
		t.Fatalf("authenticated reachability = %v", reachable)
	}
}

func TestCFGPreservesFallthroughForMalformedDirective(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "[IF 0", Command: "PPIF"},
		{Source: "PRINTL reachable"},
	}}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 2 || !reachable[1] {
		t.Fatalf("malformed directive reachability = %v", reachable)
	}
}
