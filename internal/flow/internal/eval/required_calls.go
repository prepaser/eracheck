package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	model2 "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func summaryInvocationUserFunctions(invocations []flowcall.SummaryInvocation) map[string]bool {
	var users map[string]bool
	for _, invocation := range invocations {
		if spec, ok := flowir.LookupBuiltinSpec(invocation.Target); ok && spec.HasEagerPrefix && invocation.BuiltinEffect == 0 {
			if users == nil {
				users = make(map[string]bool)
			}
			users[invocation.Target] = true
		}
	}
	return users
}

func InvocationMustEvaluate(ir flowir.Statement, invocation flowcall.SummaryInvocation, all []flowcall.SummaryInvocation) bool {
	if invocation.Optional && !invocation.DefinitelyPresent {
		return false
	}
	if increment, ok := IncrementTargetOperand(ir); ok {
		return expressionMustInvoke(increment, increment.Expression, invocation.Target, all)
	}
	command := ir.Statement().Command
	if invocation.Site != 0 {
		if live, dead, ok := summaryCachedCallOccurrences(ir); ok {
			occurrence, bound := SummaryInvocationOccurrenceAt(ir, invocation)
			if bound {
				if dead[occurrence] && !live[occurrence] {
					return false
				}
			}
		}
		if flowir.RawFormStringCommand(command) {
			// Cached operands do not retain conditional FORM guards.
			if ir.Model != nil && strings.Contains(ir.Statement().Operands, `\@`) {
				return false
			}
			if evaluated, parsed := ir.CachedEvaluatedOperands(); parsed {
				must := false
				evaluated.Each(func(expression flowir.OperandIR) bool {
					must = expressionMustInvoke(expression, expression.Expression, invocation.Target, all)
					return !must
				})
				return must
			}
			return formattedExpressionMustInvoke(ir.Statement().Operands, invocation.Target, all)
		}
	}
	if invocation.Site == 0 && (flowir.IsStaticCall(command) || flowir.IsFormCall(command)) {
		return true
	}
	if operands, ok := summaryStatementCallOperands(ir); ok {
		for index, operand := range operands {
			if spec, ok := flowir.LookupBuiltinSpec(ir.Statement().Command); ok && spec.HasEagerPrefix &&
				InvocationArgumentEvaluation(spec.Name, index, operands, nil) != pkexpr.ArgumentMustEvaluate {
				continue
			}
			if expressionMustInvoke(operand, operand.Expression, invocation.Target, all) {
				return true
			}
		}
		return false
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		return expressionMustInvoke(assignment.Target, assignment.Target.Expression, invocation.Target, all) ||
			expressionMustInvoke(assignment.Value, assignment.Value.Expression, invocation.Target, all)
	}
	expression := ir.CachedExpression()
	return expressionMustInvoke(expression, expression.Expression, invocation.Target, all)
}

func expressionMustInvoke(expression flowir.OperandIR, id model2.ExprID, target string, all []flowcall.SummaryInvocation) bool {
	if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(id) {
		return false
	}
	arena := expression.Arena
	node := arena.NodeAt(id)
	visit := func(child model2.ExprID) bool { return expressionMustInvoke(expression, child, target, all) }
	switch node.Kind {
	case model2.ExprCall:
		name := flowir.FunctionReferenceName(expression.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
		if name == flowir.FunctionReferenceName(expression.ArenaPolicy(), target) {
			return true
		}
		if node.Count == 0 {
			return false
		}
		args := make([]flowir.OperandIR, int(node.Count))
		for index := range args {
			args[index] = flowir.OperandIR{Arena: arena, Expression: arena.ArgumentAt(int(node.Left) + index), Parsed: true}
		}
		user := false
		if spec, ok := flowir.LookupBuiltinSpec(name); ok && spec.HasEagerPrefix {
			for _, invocation := range all {
				if invocation.Target == name && invocation.BuiltinEffect == 0 {
					user = true
					break
				}
			}
		}
		for index := range args {
			mode := pkexpr.ArgumentMustEvaluate
			if !user {
				mode = InvocationArgumentEvaluation(name, index, args, nil)
			}
			if mode == pkexpr.ArgumentMustEvaluate && visit(args[index].Expression) {
				return true
			}
		}
	case model2.ExprArray:
		for index := range int(node.Count) {
			if visit(arena.ArgumentAt(int(node.Left) + index)) {
				return true
			}
		}
	case model2.ExprUnary:
		return visit(node.Left)
	case model2.ExprBinary:
		if visit(node.Left) {
			return true
		}
		op := arena.SymbolValue(node.Symbol())
		if contracts.BinaryFor(op).Lazy {
			if !literalExpressionID(arena, node.Left) {
				return false
			}
			value, ok := flowir.EvalConstID(arena, node.Left, nil)
			if !ok {
				return false
			}
			if _, skipped := AbstractShortCircuitValue(flowvalue.Constant(value), op); skipped {
				return false
			}
		}
		return visit(node.Right)
	case model2.ExprConditional:
		if visit(node.Left) {
			return true
		}
		if !literalExpressionID(arena, node.Left) {
			return false
		}
		value, ok := flowir.EvalConstID(arena, node.Left, nil)
		if !ok {
			return false
		}
		if value != 0 {
			return visit(node.Right)
		}
		return visit(node.Third)
	}
	return false
}
