package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func refineAbstractStateEdge(
	nodes []Node,
	at, next int,
	state flowstate.State,
) (flowstate.State, bool) {
	if at+1 >= len(nodes) {
		return state, true
	}
	ir := CfgNodeIR(nodes[at])
	if ir.UncertainOperands() {
		return state, true
	}
	switch nodes[at].Command() {
	case "FOR":
		floweval.InvalidateForReferenceAliases(ir, state)
		return refineAbstractStateFor(ir, next == at+1, state)
	case "REPEAT":
		return state, floweval.RefineRepeatEdge(ir, next == at+1, state)
	case "IF", "ELSEIF", "WHILE", "LOOP", "SIF":
		operand := ir.CachedExpression()
		if operand.Parsed {
			return floweval.RefineAbstractStateCondition(
				operand.Arena, operand.Expression, conditionTrueEdge(nodes, at, next), state,
			)
		}
	}
	return state, true
}

func refineAbstractStateFor(
	ir flowir.Statement,
	body bool,
	state flowstate.State,
) (flowstate.State, bool) {
	if floweval.OperandViewHasStateMutation(ir.CachedOperands()) {
		floweval.InvalidateForCounter(ir, state)
		return state, true
	}
	name, low, high, refine, feasible := abstractForRange(ir, body, state)
	if !refine {
		floweval.InvalidateForCounter(ir, state)
		return state, true
	}
	if !feasible {
		return nil, false
	}
	value := flowvalue.WithAbstractDependency(flowvalue.Interval(low, high), flowvalue.AbstractRangeProof, name)
	state.SetFact(flowstate.NewFactKey(name), value)
	first, _ := ir.CachedOperands().At(0)
	if alias := floweval.ForCounterAlias(first, name, state); alias != "" {
		state.SetFact(flowstate.NewFactKey(alias), value)
	}
	return state, true
}

func pruneAbstractState(state flowstate.State, liveness *AbstractLiveness, node int) {
	if liveness == nil || node >= len(liveness.live) {
		return
	}
	dead := func(name string) bool {
		index, known := liveness.factIndex(name)
		return known && liveness.live[node][index/64]&(uint64(1)<<(index%64)) == 0
	}
	if small, ok := state.(*floweval.SmallStateView); ok {
		small.DeleteMatching(dead)
		return
	}
	state.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if dead(fact.Name) {
			state.DeleteFact(fact)
		}
		return true
	})
}
