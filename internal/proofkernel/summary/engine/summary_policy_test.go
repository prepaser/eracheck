package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummarySystemVariableRespectsExactNames(t *testing.T) {
	policy := policy2.NamePolicy{Configured: true, Variables: policy2.NameMatchExact}
	if _, ok := summarySystemVariableWithPolicy("talent", policy); ok {
		t.Fatal("exact variable spelling was folded onto a builtin")
	}
	if _, ok := summarySystemVariableWithPolicy("TALENT", policy); !ok {
		t.Fatal("canonical builtin spelling was rejected")
	}
}

func TestSummaryVerificationRejectsMixedPolicies(t *testing.T) {
	base := SummaryFunction{
		Name: "F", Header: "@F", RequestCapability: true, ClaimMayReturn: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}},
	}
	for _, test := range []struct {
		name   string
		change func(*SummaryFunction)
	}{
		{"names", func(f *SummaryFunction) {
			f.NamePolicy = policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
		}},
		{"syntax", func(f *SummaryFunction) { f.SyntaxPolicy = policy2.SyntaxPolicy{Configured: true} }},
		{"runtime", func(f *SummaryFunction) { f.Profile = value2.EngineEmueraEM }},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := base
			other.Name, other.Header = "G", "@G"
			test.change(&other)
			for name, result := range VerifySummaryClaims([]SummaryFunction{base, other}, nil) {
				if result.Fields != 0 || result.Capability != nil {
					t.Fatalf("mixed policy certified %s: %#v", name, result)
				}
			}
		})
	}
	other := base
	other.Name, other.Header = "G", "@G"
	other.NamePolicy = defaultNamePolicy()
	other.SyntaxPolicy = policy2.SyntaxPolicy{AllowFullWidthSpace: true, Configured: true}
	if result := VerifySummaryClaims([]SummaryFunction{base, other}, nil)["F"]; result.Capability == nil || !result.Capability.Valid() {
		t.Fatalf("equivalent policy rejected: %#v", result)
	}
}

func TestSummaryExpressionCacheKeepsPublishedReferences(t *testing.T) {
	cache := newSummaryExpressionCache()
	expression, ok := cache.parse("1+2")
	if !ok {
		t.Fatal("expression did not parse")
	}
	count, node := cache.arena.impl.NodeCount(), expression.node()
	if cache.bindPolicies(defaultNamePolicy(), policy2.SyntaxPolicy{Configured: true}) {
		t.Fatal("cache accepted a new policy after publishing a reference")
	}
	if cache.arena.impl.NodeCount() != count || expression.node() != node || expression.child(node.right).node().value != 2 {
		t.Fatal("policy change invalidated a published expression")
	}
}

func TestSummaryCapabilityAuthenticatesSyntaxPolicy(t *testing.T) {
	capability := testEffectCapability(t, "CALLEE", testEngineAssignment, summaryEffectEngine)
	caller := SummaryFunction{Name: "CALLER", Header: "@CALLER", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}}
	external := map[string]*SummaryCapability{"CALLEE": capability}
	if _, ok := newSummaryVerification([]SummaryFunction{caller}, external).states["CALLEE"]; !ok {
		t.Fatal("matching external policy was not imported")
	}
	caller.SyntaxPolicy = policy2.SyntaxPolicy{Configured: true}
	if _, ok := newSummaryVerification([]SummaryFunction{caller}, external).states["CALLEE"]; ok {
		t.Fatal("mismatched external syntax policy was imported")
	}
	capability.syntax = caller.SyntaxPolicy
	if capability.Valid() {
		t.Fatal("syntax policy mutation retained a valid capability")
	}
}
