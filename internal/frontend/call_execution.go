package frontend

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func markExcludedCalls(statement model.Statement, context statementCompactContext, calls []expressionCallSyntax, records []model.ExpressionCallRecord, assignment model.AssignmentParts, spans []callArgumentSpan) {
	if !strings.ContainsAny(statement.Text, "&|?") {
		return
	}
	store := context.callExpressions
	if store == nil {
		scratch := model.NewExprStore()
		store = &scratch
	}
	raw := spans != nil
	if !raw {
		spans = evaluatedOperandSpansWithAssignment(statement, context.expressionPolicy, context.policyKnown, context.debug, context.syntaxPolicy, assignment)
	}
	for _, span := range spans {
		source := statement.Text[span.start:span.end]
		if !strings.ContainsAny(source, "&|?") {
			continue
		}
		store.Reset()
		_, ends, ok := model.ParseExecutionExpressionPositions(store, source, context.syntaxPolicy)
		if !ok {
			continue
		}
		// Source ranges also cover calls inside nested formatted literals.
		for id := range ends {
			node, _ := store.Node(id)
			before, last, skipped := skippedBranch(store, node)
			if !skipped {
				continue
			}
			start, end := span.start+ends[before], span.start+ends[last]
			for i, call := range calls {
				if call.start >= start && call.end <= end {
					records[i].Excluded = true
					records[i].KnownSkipped = true
				}
			}
		}
	}
	if raw {
		return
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

func skippedBranch(store *model.ExprStore, node model.ExprNode) (before, last model.ExprID, skipped bool) {
	switch node.Kind {
	case model.ExprBinary:
		op := store.Symbol(node.Symbol())
		if op == "&&" || op == "!&" || op == "||" || op == "!|" {
			value, known := literalConditionValue(store, node.Left)
			skipOnZero := op == "&&" || op == "!&"
			return node.Left, node.Right, known && (value == 0) == skipOnZero
		}
	case model.ExprConditional:
		if value, known := literalConditionValue(store, node.Left); known {
			if value == 0 {
				return node.Left, node.Right, true
			}
			return node.Right, node.Third, true
		}
	}
	return 0, 0, false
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
