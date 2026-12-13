package cfg

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

type Block struct {
	Kind                   string          `json:"-"`
	At                     flowir.Location `json:"-"`
	SeenElse, SeenCaseElse bool            `json:"-"`
	SeenCase               bool            `json:"-"`
	CaseBodyOpen           bool            `json:"-"`
	CaseBodyExecutable     bool            `json:"-"`
	CaseRangeStart         int             `json:"-"`
	Constant               int             `json:"-"`
	StringValue            bool            `json:"-"`
	ValueTypeKnown         bool            `json:"-"`
	CaseRanges             []CaseRange     `json:"-"`
	DataCount              int             `json:"-"`
}

type CaseRange struct {
	Min, Max       int             `json:"-"`
	At             flowir.Location `json:"-"`
	Comparison     bool            `json:"-"`
	BodyExecutable bool            `json:"-"`
}
