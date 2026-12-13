package summary

import (
	"testing"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func TestSummaryCostMetricsTrackRealSolverTransfers(t *testing.T) {
	solver, _ := postCachePlanFixture(32, "GLOBAL = 1\nRETURN", false)
	solver.Solve([][]string{{"F"}})
	metrics := solver.metrics
	var transfers, postPropagations uint64
	for _, bucket := range []string{"lt32", "32to255", "ge256"} {
		for _, class := range []string{"callfree", "callbearing"} {
			prefix := "summary-cost-" + bucket + "-" + class
			transfers += summaryMetricValue(metrics, prefix+"-transfers/op")
			postPropagations += summaryMetricValue(metrics, prefix+"-post-propagations/op")
		}
	}
	if summaryMetricValue(metrics, "summary-cost-32to255-callfree-functions/op") != 1 {
		t.Fatalf("real solver function count = %+v", flowreport.AnalysisMetrics(flowreport.PublishResult(flowreport.Result{}, metrics)))
	}
	if transfers != metrics.SummaryTransfers || postPropagations != metrics.SummaryPostPropagations {
		t.Fatalf("cost counters do not match solver counters: transfers=%d post=%d summary transfers=%d post=%d", transfers, postPropagations, metrics.SummaryTransfers, metrics.SummaryPostPropagations)
	}
}
