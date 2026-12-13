package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func AuthenticatedNodes(certificate graph.CFGCertificate) []graph.Node {
	return authenticatedCFGNodes(certificate)
}

func AuthenticatedWitnessNodes(certificate graph.CFGCertificate) []graph.Node {
	nodes := authenticatedCFGNodes(certificate)
	for index := range nodes {
		value, known := authenticatedCondition(nodes[index], certificate.NamePolicy, certificate.SyntaxPolicy)
		nodes[index].SetConstant(value, known)
		nodes[index].Condition = expr.ExprCertificate{}
		nodes[index].FormTarget = nil
	}
	authenticateCases(nodes)
	return nodes
}

func LiteralDisabledBounds(nodes []graph.Node, at, value int) (int, int, bool) {
	return literalDisabledBounds(nodes, at, value)
}

func ReportableSourceNode(node graph.Node) bool { return reportableSourceNode(node) }

func DeclaredTryCGotoTarget(nodes []graph.Node, target string, policies ...policy.NamePolicy) (bool, bool) {
	return declaredTryCGotoTarget(nodes, target, policies...)
}
