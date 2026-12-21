package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func DeferredColumnNamesSelector(ir flowir.Statement, state flowstate.Reader) bool {
	_, ok := DeferredColumnNamesSelectorTarget(ir, state)
	return ok
}

func DeferredColumnNamesSelectorTarget(ir flowir.Statement, state flowstate.Reader) (flowir.OperandIR, bool) {
	if ResourceContractEngine(state) != "emuera-em" || !BuiltinAvailableInState("DT_COLUMN_NAMES", state) ||
		flowcertificate.AbstractBuiltinShadowed(state, "DT_COLUMN_NAMES") {
		return flowir.OperandIR{}, false
	}
	var args []flowir.OperandIR
	if flowir.FunctionReferenceName(ir.NamePolicy(), ir.Statement().Command) == "DT_COLUMN_NAMES" {
		args = ir.CachedOperands().Slice()
	} else if assignment, ok := ir.CachedAssignment(); ok {
		target, valid := assignment.Target.Node()
		call, parsed := assignment.Value.Node()
		if !valid || target.Kind != model.ExprName || !parsed || call.Kind != model.ExprCall || call.Count != 2 ||
			flowir.FunctionReferenceName(assignment.Value.ArenaPolicy(), assignment.Value.Arena.SymbolValue(call.Symbol())) != "DT_COLUMN_NAMES" {
			return flowir.OperandIR{}, false
		}
		for _, id := range assignment.Value.Arena.ArgSpan(call.Left, call.Count) {
			args = append(args, assignment.Value.Subexpression(id))
		}
	} else {
		return flowir.OperandIR{}, false
	}
	if len(args) != 2 || !args[0].Parsed || ExpressionHasStateMutation(args[0].Arena, args[0].Expression) || ExpressionHasUnsafeCall(args[0].Arena, args[0].Expression, state) {
		return flowir.OperandIR{}, false
	}
	array, ok := args[1].Node()
	if !ok || array.Kind != model.ExprArray || array.Count != 1 {
		return flowir.OperandIR{}, false
	}
	index := args[1].Arena.NodeAt(args[1].Arena.ArgumentAt(int(array.Left)))
	if index.Kind != model.ExprUnary || !IsIncrementOperator(args[1].Arena.SymbolValue(index.Symbol())) {
		return flowir.OperandIR{}, false
	}
	target := args[1].Subexpression(index.Left)
	node, ok := target.Node()
	return target, ok && node.Kind == model.ExprName
}

func GuardedArgumentPlan(name string) bool {
	if contracts.BuiltinActivationGuarded(name) || contracts.HasGraphicsGuards(name) {
		return true
	}
	switch name {
	case "SAVETEXT", "LOADTEXT", "REGEXPMATCH", "ENUMFILES", "GETCHARA", "GETSPCHARA", "COLOR_FROMRGB", "CONVERT",
		"XML_GET", "XML_GET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME", "MAP_GETKEYS",
		"DT_COLUMN_ADD", "DT_COLUMN_EXIST", "DT_COLUMN_REMOVE", "DT_COLUMN_NAMES":
		return true
	default:
		return false
	}
}

func nativeFrontierArgumentPlan(name string) bool {
	switch name {
	case "SAVETEXT", "LOADTEXT", "REGEXPMATCH", "ENUMFILES":
		return true
	}
	return false
}

func guardedArraySearch(name string) bool {
	switch name {
	case "MATCH", "CMATCH", "FINDELEMENT", "FINDLASTELEMENT":
		return true
	default:
		return false
	}
}

func guardedExpressionArgumentPlan(name string) bool {
	return GuardedArgumentPlan(name) || guardedArraySearch(name)
}

func guardedCallOperands(arena *flowir.Arena, args []model.ExprID) []flowir.OperandIR {
	operands := make([]flowir.OperandIR, len(args))
	for index, argument := range args {
		operands[index] = flowir.OperandIR{Arena: arena, Expression: argument, Parsed: arena.Contains(argument)}
	}
	return operands
}

func guardedArgumentOrder(name string, count int, state Context) []int {
	if order := contracts.MethodArgumentOrder(name, count, ResourceContractEngine(state.Reader) == "emuera-em"); order != nil {
		return order
	}
	order := make([]int, count)
	for index := range order {
		order[index] = index
	}
	return order
}

func GuardedStatementOperands(name string, args []flowir.OperandIR, state Context) []flowir.OperandIR {
	evaluated := make([]flowir.OperandIR, 0, len(args))
	for _, index := range guardedArgumentOrder(name, len(args), state) {
		if invocationArgumentEvaluationAt(name, index, args, state, 0) == pkexpr.ArgumentMustEvaluate {
			evaluated = append(evaluated, args[index])
		}
	}
	return evaluated
}

func guardedCallArguments(arena *flowir.Arena, call model.ExprID, name string, args []model.ExprID, state Context) []model.ExprID {
	operands := guardedCallOperands(arena, args)
	evaluated := make([]model.ExprID, 0, len(args))
	for _, index := range guardedArgumentOrder(name, len(args), state) {
		if invocationArgumentEvaluationAt(name, index, operands, state, call) == pkexpr.ArgumentMustEvaluate {
			evaluated = append(evaluated, args[index])
		}
	}
	return evaluated
}

func evaluateMutableGuardedArguments(call abstractCallIR, state Context) []model.ExprID {
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	operands := guardedCallOperands(call.arena, call.args)
	values := evaluateMutableGuardedOperands(name, operands, state, call.id)
	reached := make([]model.ExprID, len(values))
	for index, value := range values {
		reached[index] = value.id
	}
	return reached
}

func evaluateMutableGuardedOperands(name string, operands []flowir.OperandIR, state Context, call model.ExprID) []evaluatedExpressionValue {
	values := make([]evaluatedExpressionValue, 0, len(operands))
	for _, index := range guardedArgumentOrder(name, len(operands), state) {
		argument := operands[index]
		switch evaluateInvocationArgument(name, index, operands, state, call, values) {
		case pkexpr.ArgumentMustEvaluate:
			value := flowvalue.Unknown()
			if index == 0 && guardedArraySearch(name) {
				node, ok := argument.Node()
				if !ok {
					invalidateUnknownCallState(state)
				} else if node.Kind == model.ExprArray {
					for i := range int(node.Count) {
						EvalAbstractStateID(argument.Arena, argument.Arena.ArgumentAt(int(node.Left)+i), state)
					}
				}
				if ok && state.Memo != nil && state.Memo.Arena == argument.Arena && state.Memo.Values != nil {
					state.Memo.Values[argument.Expression] = value
				}
			} else {
				value = EvalAbstractStateID(argument.Arena, argument.Expression, state)
			}
			values = append(values, evaluatedExpressionValue{arena: argument.Arena, id: argument.Expression, value: value})
		case pkexpr.ArgumentMayEvaluate:
			if ExpressionHasStateMutation(argument.Arena, argument.Expression) || ExpressionHasUnsafeCall(argument.Arena, argument.Expression, state.Reader) {
				invalidateUnknownCallState(state)
			}
		}
	}
	return values
}
