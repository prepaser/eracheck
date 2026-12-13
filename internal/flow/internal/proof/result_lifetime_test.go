package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/certificate"
)

func TestWorkResultPublicationDropsProjectReferences(t *testing.T) {
	working := WorkResult{
		Audit:               &Era200AuditCollector{},
		SummaryRuntimeProof: &certificate.SourceAuthorities{},
	}
	working.Public()
	if working.Audit != nil || working.SummaryRuntimeProof != nil {
		t.Fatal("published result retained project authorities")
	}
}

func TestResultDetachAcceptsNilMetrics(t *testing.T) {
	var absent *WorkResult
	absent.Detach()
	working := WorkResult{}
	working.Detach()
	if working.Metrics != nil || working.Audit != nil || working.SummaryRuntimeProof != nil {
		t.Fatalf("nil result state changed: %#v", working)
	}
}
