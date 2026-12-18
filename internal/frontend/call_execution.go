package frontend

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type callExecution struct {
	name     string
	excluded bool
}

func markExcludedCalls(statement model.Statement, context statementCompactContext, calls []expressionCallSyntax, records []model.ExpressionCallRecord, assignment model.AssignmentParts) {
	if !strings.ContainsAny(statement.Text, "&|?") {
		return
	}
	store := context.callExpressions
	if store == nil {
		scratch := model.NewExprStore()
		store = &scratch
	}
	for _, span := range evaluatedOperandSpansWithAssignment(statement, context.expressionPolicy, context.policyKnown, context.debug, context.syntaxPolicy, assignment) {
		indexes := callsInSpan(calls, span)
		if len(indexes) == 0 {
			continue
		}
		store.Reset()
		id, ok := model.ParseExecutionExpressionWithPolicy(store, statement.Text[span.start:span.end], context.syntaxPolicy)
		if !ok {
			continue
		}
		var execution []callExecution
		visitCallExecution(store, id, false, &execution)
		if !callExecutionMatches(execution, calls, indexes) {
			continue
		}
		for i, index := range indexes {
			records[index].Excluded = execution[i].excluded
		}
	}
	all := formattedExpressionSpansWithPolicy(statement.Text, context.syntaxPolicy)
	evaluated := formattedEvaluatedExpressionSpansWithPolicy(statement.Text, context.syntaxPolicy)
	for index, call := range calls {
		if !spanContainsCall(all, call) || spanContainsCall(evaluated, call) {
			continue
		}
		records[index].Excluded = true
	}
}

func spanContainsCall(spans []expressionSpan, call expressionCallSyntax) bool {
	for _, span := range spans {
		if call.start >= span.start && call.end <= span.end {
			return true
		}
	}
	return false
}

func callsInSpan(calls []expressionCallSyntax, span callArgumentSpan) []int {
	var indexes []int
	for i, call := range calls {
		if call.start >= span.start && call.end <= span.end {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

func callExecutionMatches(execution []callExecution, calls []expressionCallSyntax, indexes []int) bool {
	if len(execution) != len(indexes) {
		return false
	}
	for i, index := range indexes {
		if !strings.EqualFold(execution[i].name, calls[index].target) {
			return false
		}
	}
	return true
}

func visitCallExecution(store *model.ExprStore, id model.ExprID, excluded bool, out *[]callExecution) {
	node, ok := store.Node(id)
	if !ok {
		return
	}
	switch node.Kind {
	case model.ExprCall, model.ExprArray:
		if node.Kind == model.ExprCall {
			*out = append(*out, callExecution{store.Symbol(node.Symbol()), excluded})
		}
		for _, child := range store.Args(node) {
			visitCallExecution(store, child, excluded, out)
		}
	case model.ExprUnary:
		visitCallExecution(store, node.Left, excluded, out)
	case model.ExprBinary:
		visitCallExecution(store, node.Left, excluded, out)
		value, known := literalConditionValue(store, node.Left)
		op := store.Symbol(node.Symbol())
		skip := known && (value == 0 && (op == "&&" || op == "!&") || value != 0 && (op == "||" || op == "!|"))
		visitCallExecution(store, node.Right, excluded || skip, out)
	case model.ExprConditional:
		visitCallExecution(store, node.Left, excluded, out)
		value, known := literalConditionValue(store, node.Left)
		visitCallExecution(store, node.Right, excluded || known && value == 0, out)
		visitCallExecution(store, node.Third, excluded || known && value != 0, out)
	}
}

func literalConditionValue(store *model.ExprStore, id model.ExprID) (int64, bool) {
	node, ok := store.Node(id)
	if !ok {
		return 0, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return int64(node.Data), true
	case model.ExprUnary:
		value, known := literalConditionValue(store, node.Left)
		if !known {
			return 0, false
		}
		return evaluateUnaryInteger(store.Symbol(node.Symbol()), value)
	case model.ExprConditional:
		value, known := literalConditionValue(store, node.Left)
		if !known {
			return 0, false
		}
		if value != 0 {
			return literalConditionValue(store, node.Right)
		}
		return literalConditionValue(store, node.Third)
	case model.ExprBinary:
		left, leftKnown := literalConditionValue(store, node.Left)
		op := store.Symbol(node.Symbol())
		if leftKnown && (left == 0 && (op == "&&" || op == "!&") || left != 0 && (op == "||" || op == "!|")) {
			return booleanInteger(op == "||" || op == "!&"), true
		}
		right, rightKnown := literalConditionValue(store, node.Right)
		if !leftKnown || !rightKnown || (op == "/" || op == "%") && left == math.MinInt64 && right == -1 {
			return 0, false
		}
		return literalBinaryValue(op, left, right)
	}
	return 0, false
}

func literalBinaryValue(op string, left, right int64) (int64, bool) {
	switch op {
	case "==":
		return booleanInteger(left == right), true
	case "!=":
		return booleanInteger(left != right), true
	case "<":
		return booleanInteger(left < right), true
	case "<=":
		return booleanInteger(left <= right), true
	case ">":
		return booleanInteger(left > right), true
	case ">=":
		return booleanInteger(left >= right), true
	case "&&", "!&":
		value := left != 0 && right != 0
		return booleanInteger(value != (op == "!&")), true
	case "||", "!|":
		value := left != 0 || right != 0
		return booleanInteger(value != (op == "!|")), true
	case "^^":
		return booleanInteger((left != 0) != (right != 0)), true
	}
	return evaluateBinaryInteger(op, left, right)
}

func booleanInteger(value bool) int64 {
	if value {
		return 1
	}
	return 0
}
