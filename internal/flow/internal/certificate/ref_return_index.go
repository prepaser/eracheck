package certificate

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func NumericRefIndexSlots(f flowir.Function) []string {
	refs := 0
	for index := range f.ParamNames {
		if index < len(f.ParamRefs) && f.ParamRefs[index] {
			refs++
			continue
		}
		if index >= len(f.ParamTypeKnown) || !f.ParamTypeKnown[index] || index >= len(f.ParamStrings) || f.ParamStrings[index] {
			return nil
		}
	}
	if refs != 1 {
		return nil
	}
	slots := append([]string(nil), f.ParamTargets...)
	for index := range slots {
		if index < len(f.ParamRefs) && f.ParamRefs[index] {
			slots[index] = ""
		}
	}
	return slots
}

func RefReturnCoordinate(arena *flowir.Arena, id model.ExprID, summary flowcall.Summary, callArena *flowir.Arena, args []model.ExprID, state flowstate.Reader) (int, map[string]bool, bool) {
	if value, ok := flowir.EvalConstID(arena, id, nil); ok {
		return value, nil, value >= 0
	}
	if len(args) != len(summary.ReturnParams) {
		return 0, nil, false
	}
	refs := 0
	for _, ref := range summary.ReturnRefs {
		if ref {
			refs++
		}
	}
	parameter, offset, ok := RefFormalCoordinate(arena, id, summary.ReturnParams)
	if refs != 1 || !ok || parameter >= len(summary.ReturnRefs) || summary.ReturnRefs[parameter] || parameter >= len(args) {
		return 0, nil, false
	}
	actual := args[parameter]
	value, facts, ok := refIndexActual(callArena, actual, state)
	if !ok {
		return 0, nil, false
	}
	value, ok = flowir.AddChecked(value, offset)
	return value, facts, ok && value >= 0
}

func RefFormalCoordinate(arena *flowir.Arena, id model.ExprID, parameters []string) (int, int, bool) {
	if parameter, ok := flowir.FormalSlotIndexID(arena, id, parameters); ok {
		return parameter, 0, true
	}
	if arena == nil || !arena.Contains(id) || arena.NodeAt(id).Kind != model.ExprBinary {
		return -1, 0, false
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if op != "+" && op != "-" {
		return -1, 0, false
	}
	left, right := node.Left, node.Right
	if parameter, ok := flowir.FormalSlotIndexID(arena, left, parameters); ok {
		value, constant := flowir.EvalConstID(arena, right, nil)
		if !constant {
			return -1, 0, false
		}
		if op == "-" {
			value = -value
			if value == flowir.IntMin() {
				return -1, 0, false
			}
		}
		return parameter, value, true
	}
	if op != "+" {
		return -1, 0, false
	}
	if parameter, ok := flowir.FormalSlotIndexID(arena, right, parameters); ok {
		value, constant := flowir.EvalConstID(arena, left, nil)
		return parameter, value, constant
	}
	return -1, 0, false
}

func refIndexActual(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) (int, map[string]bool, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, nil, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprInteger {
		return node.Integer(), nil, true
	}
	fact := flowir.StateName(arena.ArenaPolicy(), pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
	switch node.Kind {
	case model.ExprName:
	case model.ExprArray:
		if node.Count < 1 || node.Count > 2 {
			return 0, nil, false
		}
		fact = flowvalue.AbstractArrayPrefix + fact
		for index := range int(node.Count) {
			coordinate := arena.NodeAt(arena.ArgumentAt(int(node.Left) + index))
			if coordinate.Kind != model.ExprInteger || coordinate.Integer() < 0 {
				return 0, nil, false
			}
			fact += ":" + strconv.Itoa(coordinate.Integer())
		}
	default:
		return 0, nil, false
	}
	if state == nil || fact == "" {
		return 0, nil, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	return value.Min, map[string]bool{fact: true}, found && value.IsConstant() && value.Kind == flowvalue.IntervalValue
}
