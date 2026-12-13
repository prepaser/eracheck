package semantic

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/analysis"
)

type LoadingResult struct {
	result *analysis.LoadingResult
}

func PrepareLoading(project model.Project, config model.Config) *LoadingResult {
	return &LoadingResult{result: analysis.PrepareLoading(project, config)}
}

func (loading *LoadingResult) TableCandidates() []model.DiagnosticCandidate {
	return loading.result.TableCandidates()
}

func (loading *LoadingResult) Analyze() model.SemanticResult {
	return loading.result.Analyze()
}

func Analyze(project model.Project, config model.Config) model.SemanticResult {
	return PrepareLoading(project, config).Analyze()
}
