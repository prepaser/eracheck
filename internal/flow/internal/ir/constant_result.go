package ir

import (
	model "github.com/prepaser/eracheck/internal/model"
)

type constantEvalState uint8

const (
	constantUnknown constantEvalState = iota
	ConstKnown
	ConstFault
)

type constantEvalResult struct {
	Value   int               `json:"-"`
	State   constantEvalState `json:"-"`
	Blocked bool              `json:"-"`
}

func EvalConstantResultID(arena *Arena, id model.ExprID, constants map[string]int) constantEvalResult {
	if arena == nil {
		return constantEvalResult{}
	}
	result := EvalConstantResult(arena, id, ConstantEvalOptions{
		Constants: constants,
		Policy:    arena.ArenaPolicy(),
		Calls:     arena.ConstantResolver(),
	})
	state := constantUnknown
	switch result.State {
	case ConstantKnown:
		state = ConstKnown
	case ConstantFault:
		state = ConstFault
	}
	return constantEvalResult{Value: result.Value, State: state, Blocked: result.Blocked}
}
