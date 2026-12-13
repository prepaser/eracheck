package summary

import (
	"testing"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func TestSummaryPhaseMetricsAreOptIn(t *testing.T) {
	phaseNames := []string{
		"summary-phase-component-ns/op",
		"summary-phase-build-ns/op",
		"summary-phase-kernel-ns/op",
		"summary-phase-kernel-compile-ns/op",
		"summary-phase-kernel-solve-ns/op",
		"summary-phase-kernel-certify-ns/op",
	}
	for _, enabled := range []bool{false, true} {
		solver, _ := postCachePlanFixture(32, "GLOBAL = 1\nRETURN", false)
		if enabled {
			solver.metrics.EnableSummaryCostTiming()
		}
		solver.Solve([][]string{{"F"}})
		values := map[string]uint64{}
		for _, metric := range flowreport.AnalysisMetrics(flowreport.PublishResult(flowreport.Result{}, solver.metrics)) {
			values[metric.Name] = metric.Value
		}
		if !enabled {
			for _, name := range phaseNames {
				if values[name] != 0 {
					t.Fatalf("ordinary solver recorded timing: %v", values)
				}
			}
			continue
		}
		for _, name := range phaseNames {
			if _, ok := values[name]; !ok {
				t.Fatalf("missing instrumented phase %s: %v", name, values)
			}
		}
		if values["summary-cost-top-functions/op"] == 0 {
			t.Fatalf("timing-enabled solver recorded no functions: %v", values)
		}
	}
}
