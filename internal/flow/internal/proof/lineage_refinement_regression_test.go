package proof

import (
	"testing"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestLineageAuditBindsRefinedEdges(t *testing.T) {
	trace := pklineage.RuntimeFactLineageTrace{Fact: "VALUE", Value: pkvalue.Constant(0)}
	base := auditLineageTraceDigest(trace)
	trace.RefinedEdges = []pklineage.RuntimeFactEdgeRefinement{{From: 1, To: 3, Source: "SIF VALUE <= 0", Fact: "VALUE", Value: pkvalue.Constant(-10)}}
	refined := auditLineageTraceDigest(trace)
	trace.RefinedEdges[0].Value = pkvalue.Constant(1)
	if base == refined || refined == auditLineageTraceDigest(trace) {
		t.Fatal("refinement provenance was absent from the audit digest")
	}
}
