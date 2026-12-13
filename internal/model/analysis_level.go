package model

import (
	"fmt"
	"strings"
)

const (
	AnalysisLevelMinimal = "minimal"
	AnalysisLevelLight   = "light"
	AnalysisLevelMedium  = "medium"
	AnalysisLevelHeavy   = "heavy"
	AnalysisLevelFull    = "full"
)

// AnalysisPolicy describes the analysis stages enabled at a given depth.
// Stages are cumulative: each deeper policy includes the preceding stages.
type AnalysisPolicy struct {
	Level          string
	Semantic       bool
	LocalFlow      bool
	Summaries      bool
	FormFixedPoint bool
}

// AnalysisInfo describes omitted stages and input completeness.
type AnalysisInfo struct {
	Level                   string          `json:"level"`
	Skipped                 []string        `json:"skipped"`
	IncompleteSources       bool            `json:"incompleteSources,omitempty"`
	IncompleteAuxiliaryData bool            `json:"incompleteAuxiliaryData,omitempty"`
	AnalyzedFiles           *int            `json:"analyzedFiles,omitempty"`
	Withheld                *WithheldCounts `json:"withheld,omitempty"`
}

// WithheldCounts identifies uncertain inputs and sites, not inferred missing diagnostics.
type WithheldCounts struct {
	Encoding        int `json:"encoding,omitempty"`
	RuntimeSettings int `json:"runtimeSettings,omitempty"`
	Preprocessing   int `json:"preprocessing,omitempty"`
	DynamicCalls    int `json:"dynamicCalls,omitempty"`
}

func EnsureWithheld(info **AnalysisInfo, level string) *WithheldCounts {
	if *info == nil {
		*info = &AnalysisInfo{Level: AnalysisPolicyFor(level).Level}
	}
	if (*info).Withheld == nil {
		(*info).Withheld = &WithheldCounts{}
	}
	return (*info).Withheld
}

// Info returns stable output metadata for the selected policy. Full analysis
// has no omitted stages, so it does not need metadata.
func (p AnalysisPolicy) Info() *AnalysisInfo {
	return p.InfoForSources(true)
}

// InfoForSources returns output metadata, retaining full-level metadata when
// source discovery or loading was incomplete.
func (p AnalysisPolicy) InfoForSources(sourcesComplete bool) *AnalysisInfo {
	if p.Level == AnalysisLevelFull {
		if sourcesComplete {
			return nil
		}
		return &AnalysisInfo{Level: p.Level, IncompleteSources: true}
	}
	all := []string{"semantic", "local-flow", "static-summaries", "form-fixed-point"}
	count := 0
	if !p.Semantic {
		count++
	}
	if !p.LocalFlow {
		count++
	}
	if !p.Summaries {
		count++
	}
	if !p.FormFixedPoint {
		count++
	}
	skipped := make([]string, 0, count)
	for i, enabled := range []bool{p.Semantic, p.LocalFlow, p.Summaries, p.FormFixedPoint} {
		if !enabled {
			skipped = append(skipped, all[i])
		}
	}
	return &AnalysisInfo{Level: p.Level, Skipped: skipped, IncompleteSources: !sourcesComplete}
}

// NormalizeAnalysisLevel validates and canonicalizes a user-facing level.
// An empty level is the default full analysis for compatibility with older
// callers that did not have an analysis-level setting.
func NormalizeAnalysisLevel(level string) (string, error) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		return AnalysisLevelFull, nil
	}
	switch level {
	case AnalysisLevelMinimal, AnalysisLevelLight, AnalysisLevelMedium,
		AnalysisLevelHeavy, AnalysisLevelFull:
		return level, nil
	default:
		return "", fmt.Errorf("invalid analysis level %q (want minimal, light, medium, heavy, or full)", level)
	}
}

// AnalysisPolicyFor returns the stage policy for level. Invalid values are
// treated as full; callers accepting user input should validate first with
// NormalizeAnalysisLevel.
func AnalysisPolicyFor(level string) AnalysisPolicy {
	normalized, err := NormalizeAnalysisLevel(level)
	if err != nil {
		normalized = AnalysisLevelFull
	}
	policy := AnalysisPolicy{Level: normalized}
	switch normalized {
	case AnalysisLevelFull:
		policy.FormFixedPoint = true
		policy.Summaries = true
		policy.LocalFlow = true
		policy.Semantic = true
	case AnalysisLevelHeavy:
		policy.Summaries = true
		policy.LocalFlow = true
		policy.Semantic = true
	case AnalysisLevelMedium:
		policy.LocalFlow = true
		policy.Semantic = true
	case AnalysisLevelLight:
		policy.Semantic = true
	}
	return policy
}
