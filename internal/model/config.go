package model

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
	Debug         bool
	DebugSet      bool
	Proofs        bool
}
