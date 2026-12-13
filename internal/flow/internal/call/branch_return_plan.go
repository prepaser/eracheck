package call

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// branchReturnPlan is the analyzer-side view of a pure numeric branch
// function. It is built from the already typed function plan; it never parses
// source. The proofkernel gate is used only as an independent certification.
type BranchPlan struct {
	Flow       SummaryControlFlow  `json:"-"`
	Source     flowir.Source       `json:"-"`
	Parameters []string            `json:"-"`
	Defaults   []flowvalue.Value   `json:"-"`
	RefIndex   int                 `json:"-"`
	RefRank    int                 `json:"-"`
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}
