package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type ExpressionAccessKey struct {
	id      model.ExprID
	written bool
}

type AbstractEvaluationMemo struct {
	Arena *flowir.Arena `json:"-"`
	// Values record nodes already evaluated within this expression execution.
	Values   map[model.ExprID]flowvalue.Value         `json:"-"`
	Access   map[ExpressionAccessKey]ExpressionAccess `json:"-"`
	Risk     map[model.ExprID]DivisionRiskResult      `json:"-"`
	Mutation map[model.ExprID]bool                    `json:"-"`
}

const MaxAbstractStatefulReplays = 256

type AbstractReplayBudget struct {
	Remaining int `json:"-"`
}

func prepareAbstractEvaluation(arena *flowir.Arena, id model.ExprID, state Context) Context {
	if state.Started {
		return state
	}
	state.Started = true
	mutates := state.Editor != nil && expressionHasStateMutationMemo(arena, id, state.Memo)
	if mutates && state.ReplayBudget == nil {
		state.ReplayBudget = &AbstractReplayBudget{Remaining: MaxAbstractStatefulReplays}
	}
	if (state.Memo == nil || state.Memo.Arena != arena) && (mutates || abstractConstraintComplexityID(arena, id, 64) > 64) {
		state.Memo = &AbstractEvaluationMemo{
			Arena: arena, Values: make(map[model.ExprID]flowvalue.Value),
			Access: make(map[ExpressionAccessKey]ExpressionAccess),
			Risk:   make(map[model.ExprID]DivisionRiskResult),
		}
	}
	return state
}

func (s Context) Access(arena *flowir.Arena, id model.ExprID) ExpressionAccess {
	var memo *AbstractEvaluationMemo
	if s.Memo != nil && s.Memo.Arena == arena {
		memo = s.Memo
	}
	return expressionAccessMemoID(arena, id, s.Reader, false, memo)
}
