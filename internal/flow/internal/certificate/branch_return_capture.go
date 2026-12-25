package certificate

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c *Certificate) CaptureSelectedBranchFact(arena *flowir.Arena, source model.ExprNode, bundle pksummary.SummaryCallCapability, parameter int, name string, witness *application.SummaryActualWitness) {
	values := make([]pkvalue.Value, source.Count)
	for index := range values {
		if index == parameter {
			continue
		}
		if c.Values == nil {
			return
		}
		value := c.Values.ValueAt(flowir.ExprRef{Arena: arena, ID: arena.ArgumentAt(int(source.Left) + index)})
		if !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
			return
		}
		values[index] = KernelProofValue(value)
	}
	bundle.BranchReturn(values, func(selected int, suffix string) (pkvalue.Value, bool) {
		if selected != parameter {
			return pkvalue.Unknown(), false
		}
		fact := flowvalue.AbstractArrayPrefix + flowir.Key(name) + suffix
		value, exists := c.State.LookupFact(flowstate.NewFactKey(fact))
		if !exists || !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
			return pkvalue.Unknown(), false
		}
		if witness.Facts == nil {
			witness.Facts = map[string]pkexpr.Fact{}
		}
		witness.Facts[fact] = pkexpr.Fact{Value: KernelProofValue(value), Auth: ProofFactAuthentication(value)}
		c.AddFact(fact, value)
		return witness.Facts[fact].Value, true
	})
}
