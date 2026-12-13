// Package execution binds runtime contracts to typed statement occurrences.
package execution

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type Plan struct {
	contracts.Execution
	ID                  model.StatementID
	Uncertain           bool
	ConditionalPresence bool
}

func Compile(statement ir.Statement) Plan {
	return Bind(statement, statement.Statement().Command)
}

type Binding struct {
	ID                     model.StatementID
	descriptor             contracts.ExecutionID
	uncertain, conditional bool
}

func Resolve(statement ir.Statement, command string) Binding {
	uncertain := statement.UncertainOperands()
	return Binding{model.StatementID(statement.Index()), contracts.ExecutionIDFor(command), uncertain, uncertain && statement.ConditionalPresence()}
}

func (b Binding) Plan() Plan {
	return Plan{Execution: b.descriptor.Descriptor(), ID: b.ID, Uncertain: b.uncertain, ConditionalPresence: b.conditional}
}

func Bind(statement ir.Statement, command string) Plan {
	return Resolve(statement, command).Plan()
}

type Phase uint8

const (
	Runtime Phase = iota
	Construction
)

type Control uint8

const (
	Continue Control = iota
	Return
	Transfer
)

// Reached counts evaluated steps, including the step that failed.
type Outcome struct {
	InvalidateMutable bool
	BeforeOperands    bool
	Control           Control
	Completion        expr.Completion
	Phase             Phase
	Reached           int
}

func Failure(phase Phase, reached int) Outcome {
	return Outcome{Completion: expr.CompletionFailed, Phase: phase, Reached: reached}
}

func (o Outcome) Failed() bool { return o.Completion == expr.CompletionFailed }
func (o Outcome) Stops() bool  { return o.Failed() || o.Completion == expr.CompletionNoReturn }

// Rejection precedes operand evaluation. Failure with no known position cannot be ordered this way.
func Rejection(phase Phase) Outcome {
	return Outcome{Completion: expr.CompletionFailed, Phase: phase, BeforeOperands: true}
}
