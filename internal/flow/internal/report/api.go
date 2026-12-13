package report

import (
	"github.com/prepaser/eracheck/internal/contracts"

	"github.com/prepaser/eracheck/internal/model"
)

type Result struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Files         int                 `json:"files"`
	Functions     int                 `json:"functions"`
	Errors        int                 `json:"errors"`
	Warnings      int                 `json:"warnings"`
	Infos         int                 `json:"infos"`
	Diagnostics   []Diagnostic        `json:"diagnostics"`
	Analysis      *model.AnalysisInfo `json:"analysis,omitempty"`
	metrics       *Metrics
	proofs        bool
}

func WithProofs(result Result, enabled bool) Result {
	result.proofs = enabled
	return result
}

func ProofsEnabled(result Result) bool { return result.proofs }

func PublishResult(result Result, metrics *Metrics) Result {
	result.metrics = detachedMetrics(metrics)
	return result
}

func ValidateRule(code string, severity Severity) contracts.RuleSpec {
	return contracts.ValidateRule(code, severity)
}
