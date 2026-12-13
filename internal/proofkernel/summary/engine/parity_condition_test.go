package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type conditionPolicyFacts map[string]expr.Fact

func (f conditionPolicyFacts) Lookup(name string) (expr.Fact, bool) {
	value, ok := f[name]
	return value, ok
}

func exactConditionNamePolicy() policy.NamePolicy {
	return policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
}

func exactConditionCertificate() expr.ExprCertificate {
	return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "FOO", Value: Interval(-10, 10), Provenance: expr.MutableFactProvenance, Present: true, Auth: "FOO"}, {Kind: expr.ExprFact, Symbol: "foo", Value: Interval(-10, 10), Provenance: expr.MutableFactProvenance, Present: true, Auth: "foo"}, {Kind: expr.ExprInteger, Value: Constant(0), Provenance: expr.LiteralProvenance}, {Kind: expr.ExprBinary, Symbol: "<", Left: 1, Right: 3}, {Kind: expr.ExprBinary, Symbol: ">=", Left: 2, Right: 3}, {Kind: expr.ExprBinary, Symbol: "&&", Left: 4, Right: 5}}, Root: 6, Facts: conditionPolicyFacts{"FOO": {Value: Interval(-10, 10), Auth: "FOO"}, "foo": {Value: Interval(-10, 10), Auth: "foo"}}, NamePolicy: exactConditionNamePolicy()}
}

func TestReachablePreservesExactPolicyDistinctNames(t *testing.T) {
	condition := exactConditionCertificate()
	reachable := Reachable(graph.CFGCertificate{NamePolicy: condition.NamePolicy, Nodes: []graph.Node{{Source: "IF FOO < 0 && foo >= 0", Command: "IF", Condition: condition}, {Source: "PRINTL body"}, {Source: "ENDIF"}}})
	if len(reachable) < 2 || !reachable[1] {
		t.Fatalf("exact source CFG pruned reachable body: %v", reachable)
	}
}
