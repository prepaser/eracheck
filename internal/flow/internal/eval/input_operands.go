package eval

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func InputRuntimeOperands(command string, all []flowir.OperandIR, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	plan := execution.Input(command)
	switch {
	case plan.Valid() && !plan.Timed():
		count := 1
		if ResourceContractEngine(state) == "emuera-em" {
			count = 2
			if plan.StringInput() && len(all) > 1 {
				if isString, known := inputOperandStringType(all[1], state); !known || isString {
					count = 1
				}
			}
		}
		return all[:min(count, len(all))], true
	case plan.Valid() && plan.Timed():
		engine := ResourceContractEngine(state)
		count, valid := timedInputArgumentCount(command, all, state)
		if !valid {
			return nil, true
		}
		all = all[:count]
		if engine == "emuera-em" {
			order, count := plan.ModernTimedIndexes(len(all))
			ordered := make([]flowir.OperandIR, 0, count)
			for _, index := range order[:count] {
				ordered = append(ordered, all[index])
			}
			return ordered, true
		}
		count = 4
		if engine == "common" && len(all) > 4 && strings.TrimSpace(all[4].Source()) != "" {
			if _, known := flowir.EvalOperandConst(all[4], nil); !known {
				count = 2
			}
		}
		return all[:min(count, len(all))], true
	}
	return nil, false
}

func timedInputArgumentCount(command string, all []flowir.OperandIR, state flowstate.Reader) (int, bool) {
	engine := ResourceContractEngine(state)
	count := len(all)
	if count > 0 && strings.TrimSpace(all[count-1].Source()) == "" {
		count--
	}
	if count < 2 {
		return count, false
	}
	checked := 6
	if engine == "emuera-1824" {
		checked = 4
	}
	for index, operand := range all[:min(count, checked)] {
		if strings.TrimSpace(operand.Source()) == "" || !operand.Parsed {
			return count, false
		}
		isString, known := inputOperandStringType(operand, state)
		wantString := index == 3 || index == 1 && execution.Input(command).StringInput()
		if known && isString != wantString {
			return count, false
		}
	}
	return count, true
}

func InputConstructionValid(command string, all []flowir.OperandIR, state flowstate.Reader) bool {
	plan := execution.Input(command)
	switch {
	case plan.Valid() && !plan.Timed() && !plan.StringInput():
		engine := ResourceContractEngine(state)
		count := len(all)
		if count > 0 && strings.TrimSpace(all[count-1].Source()) == "" {
			count--
		}
		checked := count
		if engine == "emuera-1824" {
			checked = min(checked, 1)
		}
		for index, operand := range all[:checked] {
			if strings.TrimSpace(operand.Source()) == "" {
				if index == 0 && engine != "emuera-em" {
					return false
				}
				continue
			}
			if !operand.Parsed {
				return false
			}
			if isString, known := inputOperandStringType(operand, state); known && isString {
				return false
			}
		}
	case plan.Valid() && plan.Timed():
		_, valid := timedInputArgumentCount(command, all, state)
		return valid
	}
	return true
}

func inputOperandStringType(operand flowir.OperandIR, state flowstate.Reader) (bool, bool) {
	node, ok := operand.Node()
	if !ok {
		return false, false
	}
	if node.Kind == model.ExprBinary && operand.Arena.SymbolValue(node.Symbol()) == "*" {
		left, leftKnown := inputOperandStringType(flowir.OperandIR{Arena: operand.Arena, Expression: node.Left, Parsed: true}, state)
		right, rightKnown := inputOperandStringType(flowir.OperandIR{Arena: operand.Arena, Expression: node.Right, Parsed: true}, state)
		if leftKnown && rightKnown && !(left && right) {
			return left || right, true
		}
		return false, false
	}
	if node.Kind == model.ExprUnary || node.Kind == model.ExprBinary && operand.Arena.SymbolValue(node.Symbol()) != "+" && operand.Arena.SymbolValue(node.Symbol()) != "*" {
		return false, true
	}
	if node.Kind == model.ExprName || node.Kind == model.ExprArray {
		raw := operand.Arena.SymbolValue(node.Symbol())
		policy := flowstate.ReaderIdentifierPolicy(state)
		if name, known := policy.Normalize(pkpolicy.NameVariables, raw); known {
			if spec, found := pkcontracts.SystemVariable(name); found && policy.Equal(pkpolicy.NameVariables, raw, spec.Name) {
				return spec.Value == pkcontracts.VariableString, true
			}
		}
	}
	return expressionStringTypeIDForEngine(operand.Arena, operand.Expression, nil, ResourceContractEngine(state))
}

func OperandStringType(operand flowir.OperandIR, state flowstate.Reader) (bool, bool) {
	return inputOperandStringType(operand, state)
}

func InputConstructionKnown(command string, all []flowir.OperandIR, state flowstate.Reader) bool {
	plan := execution.Input(command)
	engine := ResourceContractEngine(state)
	start := 0
	switch {
	case plan.Valid() && !plan.Timed() && plan.StringInput():
		if len(all) > 0 && strings.ContainsAny(all[0].Source(), "{%") {
			return false
		}
		if engine != "emuera-em" {
			return true
		}
		start = 1
	case plan.Valid():
	default:
		return true
	}
	count := len(all)
	if count > 0 && strings.TrimSpace(all[count-1].Source()) == "" {
		count--
	}
	for _, operand := range all[min(start, count):count] {
		if strings.TrimSpace(operand.Source()) == "" {
			continue
		}
		if !operand.Parsed || !inputConstructionExpressionKnown(operand.Arena, operand.Expression, state, engine) {
			return false
		}
	}
	return true
}

func inputConstructionExpressionKnown(arena *flowir.Arena, id model.ExprID, state flowstate.Reader, engine string) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return false
	}
	if node.Kind == model.ExprCall {
		rawName := arena.SymbolValue(node.Symbol())
		name := flowir.Key(rawName)
		spec, ok := flowir.LookupBuiltinSpec(name)
		if !ok || !flowstate.ReaderIdentifierPolicy(state).Equal(pkpolicy.NameFunctions, rawName, spec.Name) ||
			spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled ||
			flowcertificate.AbstractBuiltinShadowed(state, name) || !flowir.BuiltinSemanticsAvailableForKind(spec, engine, contracts.BuiltinMethod) {
			return false
		}
	}
	return !expressionVisitChildren(arena, node, func(arena *flowir.Arena, child model.ExprID) bool {
		return !inputConstructionExpressionKnown(arena, child, state, engine)
	})
}

func inputConstructionMayMutate(command string, all []flowir.OperandIR, state flowstate.Reader) bool {
	engine := ResourceContractEngine(state)
	plan := execution.Input(command)
	if engine == "emuera-em" && plan.Valid() && !plan.Timed() && !plan.StringInput() {
		return false
	}
	for _, operand := range all {
		if !operand.Parsed {
			if strings.ContainsAny(operand.Source(), "{%") && (strings.Contains(operand.Source(), "(") || strings.Contains(operand.Source(), "++") || strings.Contains(operand.Source(), "--")) {
				return true
			}
			continue
		}
		if ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) && inputUniqueRestructure(operand.Arena, operand.Expression) {
			return true
		}
	}
	return false
}

func inputUniqueRestructure(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall && UniqueRestructureMethod(flowir.Key(arena.SymbolValue(node.Symbol()))) {
		return true
	}
	return expressionVisitChildren(arena, node, inputUniqueRestructure)
}

func UniqueRestructureMethod(name string) bool {
	switch name {
	case "VARSIZE", "MATCH", "CMATCH", "GETNUM", "FINDELEMENT", "FINDLASTELEMENT", "ARRAYMSORT", "REPLACE", "STRFORM", "STRJOIN", "GDRAWG", "GDRAWSPRITE", "ERDNAME":
		return true
	}
	return false
}

func inputMayRepeatMutation(command string, all []flowir.OperandIR, state flowstate.Reader) bool {
	if ResourceContractEngine(state) == "emuera-1824" {
		return false
	}
	marker, repeated := execution.Input(command).RepeatedOperands()
	if len(all) <= marker || strings.TrimSpace(all[marker].Source()) == "" {
		return false
	}
	for _, index := range repeated {
		if index < len(all) && all[index].Parsed && ExpressionHasUnsafeCall(all[index].Arena, all[index].Expression, state) {
			return true
		}
	}
	return false
}

func inputCommonMayMutate(command string, all []flowir.OperandIR, state flowstate.Reader) bool {
	if ResourceContractEngine(state) != "common" {
		return false
	}
	index := execution.Input(command).CommonMutationOperand()
	return index < len(all) && all[index].Parsed && ExpressionHasUnsafeCall(all[index].Arena, all[index].Expression, state)
}
