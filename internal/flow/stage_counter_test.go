package flow

import (
	"testing"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func TestAnalysisCounterSnapshot(t *testing.T) {
	empty := AnalysisMetrics(Result{})
	if len(empty) == 0 {
		t.Fatal("missing zero counters for shallow analysis")
	}
	for index, entry := range empty {
		if entry.Value != 0 || index > 0 && empty[index-1].Name >= entry.Name {
			t.Fatal("invalid zero counter catalog")
		}
	}
	metrics := &flowreport.Metrics{SummaryTransfers: 3}
	metrics.RecordFormRound()
	metrics.RecordFormRound()
	metrics.RecordProofEmitted(flowreport.ProofCondition)
	metrics.RecordProofEmitted(flowreport.ProofCondition)
	metrics.RecordProofEmitted(flowreport.ProofCondition)
	metrics.RecordProofEmitted(flowreport.ProofCondition)
	result := flowreport.PublishResult(flowreport.Result{}, metrics)
	snapshot := AnalysisMetrics(result)
	want := map[string]uint64{"summary-transfers/op": 3, "form-rounds/op": 2, "proof-condition-emitted/op": 4}
	for _, entry := range snapshot {
		if value, ok := want[entry.Name]; ok {
			if entry.Value != value {
				t.Fatalf("%s=%d want %d", entry.Name, entry.Value, value)
			}
			delete(want, entry.Name)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing counters: %v", want)
	}
	snapshot[0].Name = "changed"
	if AnalysisMetrics(result)[0].Name == "changed" {
		t.Fatal("snapshot aliases result")
	}
}
