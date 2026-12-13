package report

type summaryPhaseCosts struct {
	component, Build, Kernel         uint64 `json:"-"`
	Compile, Solve, Certify, Imports uint64 `json:"-"`
}

func summaryPhaseAnalysisMetrics(cost summaryCostMetrics) []AnalysisMetric {
	var transfer uint64
	for _, bucket := range cost.buckets {
		for _, class := range bucket {
			transfer += class.effectsNanos + class.returnsNanos + class.postNanos
		}
	}
	p := cost.Phases
	measured := p.Build + p.Kernel + transfer
	var remainder uint64
	if p.component > measured {
		remainder = p.component - measured
	}
	return []AnalysisMetric{
		{Name: "summary-phase-component-ns/op", Value: p.component},
		{Name: "summary-phase-build-ns/op", Value: p.Build},
		{Name: "summary-phase-kernel-ns/op", Value: p.Kernel},
		{Name: "summary-phase-kernel-compile-ns/op", Value: p.Compile},
		{Name: "summary-phase-kernel-solve-ns/op", Value: p.Solve},
		{Name: "summary-phase-kernel-certify-ns/op", Value: p.Certify},
		{Name: "summary-phase-kernel-import-ns/op", Value: p.Imports},
		{Name: "summary-phase-unmeasured-ns/op", Value: remainder},
	}
}
