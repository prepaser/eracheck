package report

import "testing"

func TestSummaryPhaseMetricsDoNotDoubleCountNestedTimings(t *testing.T) {
	cost := summaryCostMetrics{Phases: summaryPhaseCosts{
		component: 100, Build: 10, Kernel: 40, Compile: 20, Solve: 15, Certify: 5, Imports: 7,
	}}
	cost.buckets[0][0] = summaryCostCounters{effectsNanos: 3, returnsNanos: 5, postNanos: 2}
	values := map[string]uint64{}
	for _, metric := range summaryPhaseAnalysisMetrics(cost) {
		values[metric.Name] = metric.Value
	}
	if values["summary-phase-unmeasured-ns/op"] != 40 {
		t.Fatalf("nested kernel timings counted twice: %v", values)
	}
	cost.Phases.component = 1
	for _, metric := range summaryPhaseAnalysisMetrics(cost) {
		if metric.Name == "summary-phase-unmeasured-ns/op" && metric.Value != 0 {
			t.Fatal("remainder underflow")
		}
	}
}
