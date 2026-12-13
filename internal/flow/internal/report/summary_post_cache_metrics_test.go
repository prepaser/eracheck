package report

import "testing"

func TestAnalysisMetricsExposePostCacheAdmissionCounters(t *testing.T) {
	metrics := Metrics{
		SummaryPostCacheEligible:            1,
		SummaryPostCacheExcludedDisabled:    2,
		SummaryPostCacheExcludedSmall:       3,
		SummaryPostCacheExcludedGraph:       4,
		SummaryPostCacheExcludedReturnCalls: 5,
		SummaryPostCacheExcludedCallFree:    6,
	}
	got := map[string]uint64{}
	for _, metric := range AnalysisMetrics(Result{metrics: &metrics}) {
		got[metric.Name] = metric.Value
	}
	for name, want := range map[string]uint64{
		"summary-post-cache-eligible/op":              1,
		"summary-post-cache-excluded-disabled/op":     2,
		"summary-post-cache-excluded-small/op":        3,
		"summary-post-cache-excluded-graph/op":        4,
		"summary-post-cache-excluded-return-calls/op": 5,
		"summary-post-cache-excluded-call-free/op":    6,
	} {
		if got[name] != want {
			t.Fatalf("metric %s = %d, want %d", name, got[name], want)
		}
	}
}
