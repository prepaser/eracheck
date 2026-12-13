package loop

import (
	"math"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	val "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func returnRegionsValueCompare(value val.Value, operator string, literal val.Value) bool {
	if value.Kind != literal.Kind {
		return false
	}
	switch operator {
	case "==":
		return value == literal
	case "!=":
		return value != literal
	default:
		return false
	}
}

func regionPredicateValid(expr syntax.Ref, gate ReturnRegionsGate, counter string) bool {
	valid, hasCall := regionPredicateValidNode(expr, gate, counter)
	return valid && hasCall
}

func regionPredicateValidNode(expr syntax.Ref, gate ReturnRegionsGate, counter string) (bool, bool) {
	if !expr.Valid() {
		return false, false
	}
	if syntax.ExpressionCallCount(expr) == 0 {
		value, ok := regionConstant(expr)
		return ok && value.Kind == val.IntegerValue && value.Constant(), false
	}
	n := expr.Node()
	if n.Kind == syntax.Unary && expr.Symbol() == "!" {
		return regionPredicateValidNode(expr.Child(n.Left), gate, counter)
	}
	if n.Kind != syntax.Binary {
		return false, false
	}
	if expr.Symbol() == "&&" || expr.Symbol() == "||" {
		left, leftCall := regionPredicateValidNode(expr.Child(n.Left), gate, counter)
		right, rightCall := regionPredicateValidNode(expr.Child(n.Right), gate, counter)
		return left && right, leftCall || rightCall
	}
	if expr.Symbol() != "==" && expr.Symbol() != "!=" && expr.Symbol() != "<>" && expr.Symbol() != "<" && expr.Symbol() != "<=" && expr.Symbol() != ">" && expr.Symbol() != ">=" {
		return false, false
	}
	call, literal := expr.Child(n.Left), expr.Child(n.Right)
	operator := expr.Symbol()
	if literal.Node().Kind == syntax.Call {
		call, literal = literal, call
		operator = invertReturnRegionRelation(operator)
	}
	if call.Node().Kind != syntax.Call || !gate.nameMatches(call.Symbol()) || call.Node().Count != 1 {
		return false, false
	}
	arg := call.Arg(0)
	if _, ok := regionAffineOffset(arg, counter, gate.policy); !ok {
		return false, false
	}
	value, ok := regionConstant(literal)
	if syntax.ExpressionCallCount(literal) != 0 {
		return false, false
	}
	if !ok || value.Kind != val.StringValue && !value.Constant() {
		return false, false
	}
	return ((operator == "==" || operator == "!=" || operator == "<>") && value.Kind == val.StringValue || value.Kind == val.IntegerValue), true
}

func regionPredicateOffset(expr syntax.Ref, gate ReturnRegionsGate, counter string) (int, bool) {
	offsets, ok := regionPredicateOffsets(expr, gate, counter)
	if !ok || len(offsets) != 1 {
		return 0, false
	}
	return offsets[0], true
}

func regionPredicateOffsets(expr syntax.Ref, gate ReturnRegionsGate, counter string) ([]int, bool) {
	if !expr.Valid() {
		return nil, false
	}
	n := expr.Node()
	if syntax.ExpressionCallCount(expr) == 0 {
		value, ok := regionConstant(expr)
		if !ok || value.Kind != val.IntegerValue || !value.Constant() {
			return nil, false
		}
		return nil, true
	}
	if n.Kind == syntax.Unary && expr.Symbol() == "!" {
		return regionPredicateOffsets(expr.Child(n.Left), gate, counter)
	}
	if n.Kind == syntax.Binary && (expr.Symbol() == "&&" || expr.Symbol() == "||") {
		left, lok := regionPredicateOffsets(expr.Child(n.Left), gate, counter)
		right, rok := regionPredicateOffsets(expr.Child(n.Right), gate, counter)
		if !lok || !rok {
			return nil, false
		}
		return mergeRegionPredicateOffsets(left, right), true
	}
	if n.Kind != syntax.Binary {
		return nil, false
	}
	call := expr.Child(n.Left)
	if call.Node().Kind != syntax.Call {
		call = expr.Child(n.Right)
	}
	if call.Node().Kind != syntax.Call || !gate.nameMatches(call.Symbol()) || call.Node().Count != 1 {
		return nil, false
	}
	offset, ok := regionAffineOffset(call.Arg(0), counter, gate.policy)
	if !ok {
		return nil, false
	}
	return []int{offset}, true
}

func mergeRegionPredicateOffsets(left, right []int) []int {
	offsets := append(append([]int(nil), left...), right...)
	if len(offsets) < 2 {
		return offsets
	}
	sort.Ints(offsets)
	unique := offsets[:1]
	for _, offset := range offsets[1:] {
		if offset != unique[len(unique)-1] {
			unique = append(unique, offset)
		}
	}
	return unique
}

func regionPredicateValues(expr syntax.Ref, counter string, lookup func(int) (val.Value, bool)) (bool, bool) {
	if !expr.Valid() {
		return false, false
	}
	n := expr.Node()
	if syntax.ExpressionCallCount(expr) == 0 {
		value, ok := regionConstant(expr)
		return ok && value.Kind == val.IntegerValue && value.Constant() && value.Min != 0, ok
	}
	if n.Kind == syntax.Unary && expr.Symbol() == "!" {
		value, ok := regionPredicateValues(expr.Child(n.Left), counter, lookup)
		return !value, ok
	}
	if n.Kind == syntax.Binary && (expr.Symbol() == "&&" || expr.Symbol() == "||") {
		left, lok := regionPredicateValues(expr.Child(n.Left), counter, lookup)
		if expr.Symbol() == "&&" && lok && !left || expr.Symbol() == "||" && lok && left {
			return left, true
		}
		right, rok := regionPredicateValues(expr.Child(n.Right), counter, lookup)
		if !lok || !rok {
			return false, false
		}
		if expr.Symbol() == "&&" {
			return left && right, true
		}
		return left || right, true
	}
	if n.Kind != syntax.Binary {
		return false, false
	}
	call := expr.Child(n.Left)
	if call.Node().Kind != syntax.Call {
		call = expr.Child(n.Right)
	}
	if call.Node().Kind != syntax.Call || call.Node().Count != 1 {
		return false, false
	}
	offset, ok := regionAffineOffset(call.Arg(0), counter, expr.Policy())
	if !ok {
		return false, false
	}
	value, ok := lookup(offset)
	if !ok {
		return false, false
	}
	return regionPredicateValue(expr, value)
}

func regionAffineOffset(expr syntax.Ref, counter string, policies ...policy.NamePolicy) (int, bool) {
	if !expr.Valid() {
		return 0, false
	}
	names := expr.Policy()
	if len(policies) > 0 {
		names = policies[0]
	}
	n := expr.Node()
	if n.Kind == syntax.Identifier {
		name, nameOK := names.Normalize(policy.NameVariables, expr.Symbol())
		formal, formalOK := names.Normalize(policy.NameVariables, counter)
		return 0, nameOK && formalOK && name == formal
	}
	if n.Kind != syntax.Binary || expr.Symbol() != "+" && expr.Symbol() != "-" {
		return 0, false
	}
	left, right := expr.Child(n.Left), expr.Child(n.Right)
	leftName, leftOK := names.Normalize(policy.NameVariables, left.Symbol())
	formal, formalOK := names.Normalize(policy.NameVariables, counter)
	if left.Valid() && left.Node().Kind == syntax.Identifier && leftOK && formalOK && leftName == formal {
		if syntax.ExpressionCallCount(right) != 0 {
			return 0, false
		}
		value, ok := regionConstant(right)
		if !ok || !value.Constant() || value.Kind != val.IntegerValue {
			return 0, false
		}
		if expr.Symbol() == "-" {
			if value.Min == math.MinInt {
				return 0, false
			}
			return -value.Min, true
		}
		return value.Min, true
	}
	rightName, rightOK := names.Normalize(policy.NameVariables, right.Symbol())
	if expr.Symbol() == "+" && right.Valid() && right.Node().Kind == syntax.Identifier && rightOK && formalOK && rightName == formal {
		if syntax.ExpressionCallCount(left) != 0 {
			return 0, false
		}
		value, ok := regionConstant(left)
		return value.Min, ok && value.Constant() && value.Kind == val.IntegerValue
	}
	return 0, false
}

func regionPredicateValue(expr syntax.Ref, value val.Value) (bool, bool) {
	if syntax.ExpressionCallCount(expr) == 0 {
		constant, ok := regionConstant(expr)
		return ok && constant.Kind == val.IntegerValue && constant.Constant() && constant.Min != 0, ok
	}
	n := expr.Node()
	if n.Kind == syntax.Unary {
		result, ok := regionPredicateValue(expr.Child(n.Left), value)
		return !result, ok
	}
	if expr.Symbol() == "&&" || expr.Symbol() == "||" {
		left, lok := regionPredicateValue(expr.Child(n.Left), value)
		right, rok := regionPredicateValue(expr.Child(n.Right), value)
		if expr.Symbol() == "&&" {
			return left && right, lok && rok
		}
		return left || right, lok && rok
	}
	literal := expr.Child(n.Right)
	operator := expr.Symbol()
	if literal.Node().Kind == syntax.Call {
		literal = expr.Child(n.Left)
		operator = invertReturnRegionRelation(operator)
	}
	other, ok := regionConstant(literal)
	if !ok || value.Kind != other.Kind {
		return false, false
	}
	op := operator
	if op == "<>" {
		op = "!="
	}
	if op != "==" && op != "!=" && value.Kind != val.IntegerValue || value.Kind == val.IntegerValue && other.Kind != val.IntegerValue {
		return false, false
	}
	if value.Kind == val.IntegerValue {
		if !value.Constant() || !other.Constant() {
			return false, false
		}
		switch op {
		case "<":
			return value.Min < other.Min, true
		case "<=":
			return value.Min <= other.Min, true
		case ">":
			return value.Min > other.Min, true
		case ">=":
			return value.Min >= other.Min, true
		}
	}
	return returnRegionsValueCompare(value, op, other), true
}

func invertReturnRegionRelation(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return op
	}
}
