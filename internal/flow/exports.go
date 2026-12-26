package flow

import flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

func AnalysisMetrics(result Result) []AnalysisMetric {
	return flowreport.AnalysisMetrics(result)
}

type Result = flowreport.Result
