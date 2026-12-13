package report

import "testing"

func TestResultDetachCopiesMetricsAndDropsProjectReferences(t *testing.T) {
	original := &Metrics{CfgNodes: 17, mapNodes: 11, proofRejected: 3}
	original.ProofClaims[ProofCondition].Emitted = 5
	result := PublishResult(Result{}, original)
	if result.metrics == nil || result.metrics == original {
		t.Fatal("result retained project metrics")
	}
	if *result.metrics != *original {
		t.Fatalf("metric snapshot changed: got %#v want %#v", *result.metrics, *original)
	}

	original.CfgNodes = 99
	original.ProofClaims[ProofCondition].Emitted = 101
	if result.metrics.CfgNodes != 17 || result.metrics.ProofClaims[ProofCondition].Emitted != 5 {
		t.Fatalf("metric snapshot aliases source: %#v", *result.metrics)
	}
}

func TestPublishResultAcceptsNilMetrics(t *testing.T) {
	result := PublishResult(Result{}, nil)
	if result.metrics != nil {
		t.Fatalf("nil metrics retained: %#v", result.metrics)
	}
}
