package model

import (
	"fmt"
	"strings"
)

type ExpressionEvaluation uint8

const (
	ExpressionEvaluationNone ExpressionEvaluation = iota
	ExpressionEvaluationTopLevel
	ExpressionEvaluationWhole
	ExpressionEvaluationFormatted
	ExpressionEvaluationEagerPrefix
	ExpressionEvaluationFirst
)

type ExpressionPolicy struct {
	Mode      ExpressionEvaluation
	Eager     uint8
	DebugOnly bool
}

// Config is the immutable configuration shared by analysis stages.
type Config struct {
	Exclude  []string
	Defines  map[string]bool
	Builtins map[string]bool
	// AnalysisLevel selects how far the analysis pipeline is executed. An
	// empty value has the same meaning as full for backwards compatibility.
	AnalysisLevel string
	Engine        string
	World         string
	Encoding      string
	Debug         bool
	DebugSet      bool
	Proofs        bool
}

func NormalizeEncoding(value string) (string, error) {
	switch name := strings.ToLower(strings.TrimSpace(value)); name {
	case "", "auto", "utf-8", "cp932", "cp949":
		return name, nil
	default:
		return "", fmt.Errorf("unknown encoding %q", value)
	}
}

func NormalizeWorld(value string) (string, error) {
	switch name := strings.ToLower(strings.TrimSpace(value)); name {
	case "", "open", "closed":
		return name, nil
	default:
		return "", fmt.Errorf("unknown world %q", value)
	}
}
