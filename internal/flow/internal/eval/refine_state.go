package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func RefineAbstractStateCondition(
	arena *flowir.Arena,
	id model.ExprID,
	truth bool,
	state flowstate.State,
) (flowstate.State, bool) {
	if arena == nil || !arena.Contains(id) {
		return state, true
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprUnary && op == "!" {
		return RefineAbstractStateCondition(arena, node.Left, !truth, state)
	}
	if node.Kind != model.ExprBinary {
		if node.Kind == model.ExprName {
			value := EvalAbstractStateID(arena, id, Context{Reader: state})
			if value.IsConstant() {
				return state, (value.Min != 0) == truth
			}
		}
		return state, true
	}
	if AbstractEvaluationOrderRisk(arena, id, state) {
		return state, true
	}
	if next, handled, ok := refineAbstractLogicalCondition(arena, node, op, truth, state); handled {
		return next, ok
	}
	name, operator, limit, ok := FactComparisonConstraint(arena, node, state)
	if !ok {
		return state, true
	}
	value, ok := state.LookupFact(flowstate.NewFactKey(name))
	if !ok || !value.Known() {
		if !flowvalue.ImmutableAbstractName(name) && (!ok || !value.Tracked()) && (operator == "==" && truth || operator == "!=" && !truth) && limit.IsConstant() {
			state.SetFact(flowstate.NewFactKey(name), flowvalue.WithAbstractDependency(limit, flowvalue.AbstractRangeProof, name))
		}
		return state, true
	}
	refined, feasible := RefinedComparisonValue(value, operator, limit, truth)
	if !feasible {
		return nil, false
	}
	if refined != value {
		state.SetFact(flowstate.NewFactKey(name), flowvalue.WithAbstractDependency(
			refined, flowvalue.AbstractRangeProof, name,
		))
	}
	return state, true
}

func refineAbstractLogicalCondition(arena *flowir.Arena, node model.ExprNode, op string, truth bool, state flowstate.State) (flowstate.State, bool, bool) {
	if op != "&&" || !truth {
		if op != "||" || truth {
			return nil, false, false
		}
	}
	next, ok := RefineAbstractStateCondition(arena, node.Left, truth, state)
	if !ok {
		return nil, true, false
	}
	next, ok = RefineAbstractStateCondition(arena, node.Right, truth, next)
	return next, true, ok
}
