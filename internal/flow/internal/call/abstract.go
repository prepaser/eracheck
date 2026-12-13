package call

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

type StructuredReturnCandidateKind uint8

const (
	StructuredReturnNone StructuredReturnCandidateKind = iota
	StructuredReturnCFG
	StructuredReturnDefault
)

type StructuredReturnPlan struct {
	Returns        []flowir.ExprRef `json:"-"`
	IncludeDefault bool             `json:"-"`
	Valid          bool             `json:"-"`
}
