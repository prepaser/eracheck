package expr

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

type Reader interface {
	Expr(model.ExprID) (model.ExprNode, bool)
	ExprArgs(model.ExprNode) []model.ExprID
	Symbol(model.SymbolID) string
}

type Resolver func(string, []int) (int, bool)

type Result struct {
	Value int
	Known bool
	Fault string
}

func Evaluate(source string, constants map[string]int, normalize func(string) string, resolve Resolver) (int, bool) {
	return EvaluateWithFallback(source, constants, nil, normalize, resolve)
}

func EvaluateWithFallback(source string, constants, fallback map[string]int, normalize func(string) string, resolve Resolver) (int, bool) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return 0, false
	}
	result := evaluateID(&store, id, constants, fallback, normalize, resolve)
	return result.Value, result.Known
}

func EvaluateID(reader Reader, id model.ExprID, constants map[string]int, normalize func(string) string, resolve Resolver) Result {
	return evaluateID(reader, id, constants, nil, normalize, resolve)
}

func evaluateID(reader Reader, id model.ExprID, constants, fallback map[string]int, normalize func(string) string, resolve Resolver) Result {
	node, ok := reader.Expr(id)
	if !ok {
		return Result{}
	}
	eval := func(child model.ExprID) Result {
		return evaluateID(reader, child, constants, fallback, normalize, resolve)
	}
	switch node.Kind {
	case model.ExprInteger:
		return Result{Value: node.Integer(), Known: true}
	case model.ExprName:
		name := reader.Symbol(node.Symbol())
		if normalize != nil {
			name = normalize(name)
		}
		value, exists := constants[name]
		if !exists {
			value, exists = fallback[name]
		}
		return Result{Value: value, Known: exists}
	case model.ExprUnary:
		operand := eval(node.Left)
		if !operand.Known {
			return operand
		}
		switch reader.Symbol(node.Symbol()) {
		case "+":
			return operand
		case "-":
			if operand.Value != MinInteger() {
				return Result{Value: -operand.Value, Known: true}
			}
		case "!":
			return Result{Value: Bool(operand.Value == 0), Known: true}
		case "~":
			return Result{Value: ^operand.Value, Known: true}
		}
	case model.ExprBinary:
		left := eval(node.Left)
		if left.Fault != "" {
			return left
		}
		op := reader.Symbol(node.Symbol())
		if value, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
			return Result{Value: value, Known: true}
		}
		if !left.Known && contracts.BinaryFor(op).Lazy {
			return Result{}
		}
		right := eval(node.Right)
		if right.Fault != "" {
			return right
		}
		if (op == "/" || op == "%") && right.Known && right.Value == 0 {
			return Result{Fault: "division or remainder by zero"}
		}
		if !left.Known || !right.Known {
			return Result{}
		}
		if (op == "/" || op == "%") && left.Value == MinInteger() && right.Value == -1 {
			return Result{Fault: "integer division or remainder overflow"}
		}
		value, known := Binary(op, left.Value, right.Value)
		return Result{Value: value, Known: known}
	case model.ExprConditional:
		condition := eval(node.Left)
		if !condition.Known {
			return condition
		}
		if condition.Value != 0 {
			return eval(node.Right)
		}
		return eval(node.Third)
	case model.ExprCall:
		args := reader.ExprArgs(node)
		values := make([]int, len(args))
		name := reader.Symbol(node.Symbol())
		call := resolve
		if call == nil {
			call = func(name string, values []int) (int, bool) {
				return Call(name, values)
			}
		}
		if _, known := call(name, values); !known {
			return Result{}
		}
		for i, arg := range args {
			value := eval(arg)
			if value.Fault != "" {
				return value
			}
			if !value.Known {
				return Result{}
			}
			values[i] = value.Value
		}
		value, known := call(name, values)
		return Result{Value: value, Known: known}
	}
	return Result{}
}

func ArithmeticFault(source string, constants map[string]int, normalize func(string) string, resolve Resolver) string {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return ""
	}
	return EvaluateID(&store, id, constants, normalize, resolve).Fault
}

func EagerArithmeticFault(source string, constants map[string]int, normalize func(string) string, resolve Resolver) string {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return ""
	}
	return EagerFault(&store, id, constants, normalize, resolve)
}

func EagerFault(reader Reader, id model.ExprID, constants map[string]int, normalize func(string) string, resolve Resolver) string {
	node, ok := reader.Expr(id)
	if !ok {
		return ""
	}
	children := func(ids []model.ExprID) string {
		for _, child := range ids {
			if fault := EagerFault(reader, child, constants, normalize, resolve); fault != "" {
				return fault
			}
		}
		return ""
	}
	switch node.Kind {
	case model.ExprUnary:
		if fault := EagerFault(reader, node.Left, constants, normalize, resolve); fault != "" {
			return fault
		}
	case model.ExprBinary:
		if fault := children([]model.ExprID{node.Left, node.Right}); fault != "" {
			return fault
		}
		op := reader.Symbol(node.Symbol())
		if op == "/" || op == "%" {
			right := EvaluateID(reader, node.Right, constants, normalize, resolve)
			if right.Fault != "" {
				return right.Fault
			}
			if right.Known && right.Value == 0 {
				return "division or remainder by zero"
			}
			left := EvaluateID(reader, node.Left, constants, normalize, resolve)
			if left.Known && right.Known && left.Value == MinInteger() && right.Value == -1 {
				return "integer division or remainder overflow"
			}
		}
	case model.ExprConditional:
		if fault := children([]model.ExprID{node.Left, node.Right, node.Third}); fault != "" {
			return fault
		}
	case model.ExprCall, model.ExprArray:
		if fault := children(reader.ExprArgs(node)); fault != "" {
			return fault
		}
	}
	return EvaluateID(reader, id, constants, normalize, resolve).Fault
}

func Binary(op string, left, right int) (int, bool) {
	switch op {
	case "+":
		return integerAdd(left, right)
	case "-":
		return integerSubtract(left, right)
	case "*":
		return integerMultiply(left, right)
	case "/", "%":
		return integerDivide(op, left, right)
	case "<<":
		return integerShiftLeft(left, right)
	case ">>":
		return integerShiftRight(left, right)
	case "&":
		return left & right, true
	case "|":
		return left | right, true
	case "^":
		return left ^ right, true
	case "==":
		return Bool(left == right), true
	case "!=", "<>":
		return Bool(left != right), true
	case "<":
		return Bool(left < right), true
	case "<=":
		return Bool(left <= right), true
	case ">":
		return Bool(left > right), true
	case ">=":
		return Bool(left >= right), true
	case "&&":
		return Bool(left != 0 && right != 0), true
	case "||":
		return Bool(left != 0 || right != 0), true
	case "^^":
		return Bool((left != 0) != (right != 0)), true
	case "!&":
		return Bool(left == 0 || right == 0), true
	case "!|":
		return Bool(left == 0 && right == 0), true
	}
	return 0, false
}

func Call(name string, values []int) (int, bool) {
	switch normalizeBuiltin(name) {
	case "ABS":
		return integerAbs(values)
	case "SIGN":
		return integerSign(values)
	case "MAX", "MIN":
		return integerMinMax(normalizeBuiltin(name), values)
	case "LIMIT":
		if len(values) == 3 {
			if values[0] < values[1] {
				return values[1], true
			}
			if values[0] > values[2] {
				return values[2], true
			}
			return values[0], true
		}
	case "GETBIT":
		if len(values) == 2 && values[1] >= 0 && values[1] <= 63 {
			return values[0] >> values[1] & 1, true
		}
	case "INRANGE":
		if len(values) == 3 {
			return Bool(values[0] >= values[1] && values[0] <= values[2]), true
		}
	case "SQRT":
		if len(values) == 1 && values[0] >= 0 {
			return int(math.Sqrt(float64(values[0]))), true
		}
	case "POWER":
		return exactPower(values)
	}
	return 0, false
}

func exactPower(values []int) (int, bool) {
	if len(values) != 2 {
		return 0, false
	}
	base, exponent := values[0], values[1]
	switch {
	case exponent == 0:
		return 1, true
	case base == 0:
		if exponent > 0 {
			return 0, true
		}
		return 0, false
	case base == 1:
		return 1, true
	case base == -1:
		if exponent < -(1<<53) || exponent > 1<<53 {
			return 0, false
		}
		if exponent&1 == 0 {
			return 1, true
		}
		return -1, true
	case exponent < 0:
		return 0, true
	case exponent > 53:
		return 0, false
	}
	result := 1
	for range exponent {
		var ok bool
		result, ok = integerMultiply(result, base)
		if !ok || result < -(1<<53) || result > 1<<53 {
			return 0, false
		}
	}
	return result, true
}

func integerAdd(left, right int) (int, bool) {
	if right > 0 && left > MaxInteger()-right || right < 0 && left < MinInteger()-right {
		return 0, false
	}
	return left + right, true
}

func integerSubtract(left, right int) (int, bool) {
	if right > 0 && left < MinInteger()+right || right < 0 && left > MaxInteger()+right {
		return 0, false
	}
	return left - right, true
}

func integerMultiply(left, right int) (int, bool) {
	if left == 0 || right == 0 {
		return 0, true
	}
	if left == -1 && right == MinInteger() || right == -1 && left == MinInteger() {
		return 0, false
	}
	value := left * right
	return value, value/right == left
}

func integerDivide(op string, left, right int) (int, bool) {
	if right == 0 || left == MinInteger() && right == -1 {
		return 0, false
	}
	if op == "/" {
		return left / right, true
	}
	return left % right, true
}

func integerShiftLeft(left, right int) (int, bool) {
	if right < 0 || right >= strconv.IntSize {
		return 0, false
	}
	value := left << right
	return value, value>>right == left
}

func integerShiftRight(left, right int) (int, bool) {
	if right < 0 || right >= strconv.IntSize {
		return 0, false
	}
	return left >> right, true
}

func integerAbs(values []int) (int, bool) {
	if len(values) != 1 || values[0] == MinInteger() {
		return 0, false
	}
	return max(values[0], -values[0]), true
}

func integerSign(values []int) (int, bool) {
	if len(values) != 1 {
		return 0, false
	}
	return Bool(values[0] > 0) - Bool(values[0] < 0), true
}

func integerMinMax(name string, values []int) (int, bool) {
	if len(values) == 0 {
		return 0, false
	}
	result := values[0]
	for _, value := range values[1:] {
		if normalizeBuiltin(name) == "MAX" {
			result = max(result, value)
		} else {
			result = min(result, value)
		}
	}
	return result, true
}

func Bool(value bool) int {
	if value {
		return 1
	}
	return 0
}

func MaxInteger() int { return int(^uint(0) >> 1) }
func MinInteger() int { return -MaxInteger() - 1 }

func normalizeBuiltin(value string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
}
