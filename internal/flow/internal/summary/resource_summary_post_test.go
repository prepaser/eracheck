package summary

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestApplySummaryVerificationAcceptsResourcePostToken(t *testing.T) {
	name := "$STATE:MAP:items"
	verification := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "MAIN", Header: "@MAIN", Profile: pkvalue.EngineEmueraEM,
		CFG:            graph.CFGCertificate{Profile: pkvalue.EngineEmueraEM, Nodes: []graph.Node{{Source: `MAP_CREATE("items")`}, {Source: "RETURN"}}},
		ClaimResources: map[string]pkvalue.Value{name: pkvalue.Constant(1)},
	}}, nil)["MAIN"]
	summary := flowcall.Summary{ResourceValues: map[string]flowvalue.Value{name: flowvalue.Constant(1)}}
	applySummaryVerification(&summary, "MAIN", verification)
	if summary.Certified&flowcall.SummaryCertifiedResourcePost == 0 || !summary.CertifiedPost.Resource(name) {
		t.Fatalf("resource post certification = %#v / %#v; verification=%#v", summary.Certified, summary.CertifiedPost, verification)
	}
}
