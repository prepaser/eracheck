package engine

import (
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func graphCertificate(certificate graph.CFGCertificate, gateName string) (*graph.VerifiedCFG, bool) {
	nodes := append(append([]graph.Node(nil), certificate.Nodes...), graph.Node{})
	originalAuthority := certificate.Authority
	certificate, targets := prepareCompiledNodes(certificate, nodes)
	if originalAuthority != nil && certificate.Authority == nil {
		return nil, false
	}
	input, ok := topologyInput(nodes, certificate, targets)
	if !ok {
		return nil, false
	}
	conditions := make([]expr.ExprCertificate, len(nodes))
	authorizations := make([]summaryauth.CFGCallAuthorization, len(nodes))
	normalized := ""
	if gateName != "" {
		var ok bool
		normalized, ok = certificate.NamePolicy.Normalize(policy.NameFunctions, gateName)
		if !ok || normalized == "" {
			return nil, false
		}
	}
	for i, node := range nodes {
		conditions[i] = node.Condition
		if gateName == "" || certificate.Authority == nil || node.Condition.Summaries == nil {
			continue
		}
		proof, found := node.Condition.Summaries.LookupSummaryProof(gateName)
		if !found || !gateProofMatchesAuthority(certificate.Authority, normalized, proof) {
			continue
		}
		authorizations[i], _ = summaryauth.IssueCFGCallAuthorization(proof, certificate.Authority.CatalogDigest(), certificate.Authority.SourceDigest())
	}
	return graph.NewVerifiedCFG(input, summaryauth.IssueCFGTopologyProof(input.Digest()), conditions, authorizations)
}
