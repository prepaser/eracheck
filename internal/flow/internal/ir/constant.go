package ir

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type ConstantEvalState uint8

const (
	ConstantUnknown ConstantEvalState = iota
	ConstantKnown
	ConstantFault
)

type ConstantEvalResult struct {
	Value   int
	State   ConstantEvalState
	Blocked bool
}

type ConstantCallResolver interface {
	ConstantCallName(name string, count int) (string, bool)
}

type ConstantCallResolverFunc func(name string, count int) (string, bool)

func (f ConstantCallResolverFunc) ConstantCallName(name string, count int) (string, bool) {
	if f == nil {
		return "", false
	}
	return f(name, count)
}

type FunctionBinding struct {
	Expression   bool
	StringReturn bool
	Definite     bool
	Ambiguous    bool
	Duplicate    bool
}

type ConstantCallBindings struct {
	Functions map[string]FunctionBinding
	Custom    map[string]bool
	Engine    string
	Policy    pkpolicy.NamePolicy
	Complete  bool
}

func (m ConstantCallBindings) ConstantCallName(name string, count int) (string, bool) {
	policy := m.Policy
	engine := "common"
	if m.Engine != "" {
		engine = m.Engine
	}
	resolved, known := policy.Normalize(pkpolicy.NameFunctions, name)
	if !known {
		return "", false
	}
	if m.Custom[resolved] {
		return "", false
	}
	if f, exists := m.Functions[resolved]; exists && (f.Expression || f.Ambiguous || f.Duplicate || !f.Definite) {
		return "", false
	}
	name = resolved
	resolved, known = policy.Normalize(pkpolicy.NameFunctions, name)
	if !known {
		return "", false
	}
	spec, exists := contracts.BuiltinView(resolved)
	if !exists || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled ||
		!contracts.BuiltinMethodSemanticsAvailable(spec, engine) {
		return "", false
	}
	contract := spec.MethodContractForEngine(engine)
	if contract == nil || count < contract.Min || contract.Max >= 0 && count > contract.Max {
		return "", false
	}
	if counts := spec.CountContractsForSemantics(engine); counts != nil {
		if _, valid := counts[count]; !valid {
			return "", false
		}
	}
	return spec.Name, true
}

type ConstantEvalOptions struct {
	Constants map[string]int
	Policy    pkpolicy.NamePolicy
	Calls     ConstantCallResolver
}

func EvalConstantResult(a ExprReader, id ExprID, options ConstantEvalOptions) ConstantEvalResult {
	if a == nil || !a.Valid(id) {
		return ConstantEvalResult{}
	}
	node := a.Node(id)
	if node.Kind == ExprInteger {
		return constantNumber(node.Integer())
	}
	op := a.Symbol(node.Symbol())
	switch node.Kind {
	case ExprName:
		name, known := options.Policy.Normalize(pkpolicy.NameVariables, op)
		if value, ok := options.Constants[name]; known && ok {
			return constantNumber(value)
		}
	case ExprUnary:
		value := EvalConstantResult(a, node.Left, options)
		if value.State == ConstantFault {
			return value
		}
		if isIncrementOperator(op) {
			return ConstantEvalResult{Blocked: true}
		}
		if value.State != ConstantKnown {
			return value
		}
		switch op {
		case "+":
			return value
		case "!":
			return constantNumber(BoolValue(value.Value == 0))
		case "~":
			return constantNumber(^value.Value)
		case "-":
			if value.Value != MinInt() {
				return constantNumber(-value.Value)
			}
		}
		return ConstantEvalResult{Blocked: true}
	case ExprBinary:
		left := EvalConstantResult(a, node.Left, options)
		if left.State == ConstantFault {
			return left
		}
		if value, ok := contracts.ShortCircuit(op, left.Value, left.State == ConstantKnown); ok {
			return constantNumber(value)
		}
		right := EvalConstantResult(a, node.Right, options)
		if left.State == ConstantKnown && right.State == ConstantFault {
			return right
		}
		if (op == "/" || op == "%") && right.State == ConstantKnown && right.Value == 0 {
			return ConstantEvalResult{State: ConstantFault, Blocked: true}
		}
		blocked := left.Blocked || right.Blocked || right.State == ConstantFault
		if left.State != ConstantKnown || right.State != ConstantKnown {
			if !blocked {
				if value, ok := contracts.ShortCircuit(op, right.Value, right.State == ConstantKnown); ok {
					return constantNumber(value)
				}
			}
			return ConstantEvalResult{Blocked: blocked}
		}
		if value, ok := EvalIntBinary(op, left.Value, right.Value); ok {
			return constantNumber(value)
		}
		return ConstantEvalResult{Blocked: true}
	case ExprConditional:
		condition := EvalConstantResult(a, node.Left, options)
		if condition.State == ConstantFault {
			return condition
		}
		if condition.State == ConstantKnown {
			selected := node.Third
			if condition.Value != 0 {
				selected = node.Right
			}
			return EvalConstantResult(a, selected, options)
		}
		left := EvalConstantResult(a, node.Right, options)
		right := EvalConstantResult(a, node.Third, options)
		return ConstantEvalResult{Blocked: condition.Blocked || left.Blocked || right.Blocked || left.State == ConstantFault || right.State == ConstantFault}
	case ExprCall, ExprArray:
		callName, validCall := "", false
		if node.Kind == ExprCall {
			if options.Calls != nil {
				callName, validCall = options.Calls.ConstantCallName(op, int(node.Count))
			} else {
				callName, validCall = (ConstantCallBindings{Policy: options.Policy}).ConstantCallName(op, int(node.Count))
			}
		}
		var local [8]int
		values := local[:min(int(node.Count), len(local))]
		if int(node.Count) > len(local) {
			values = make([]int, node.Count)
		}
		known, blocked := true, false
		for index := range values {
			arg := EvalConstantResult(a, a.ArgAt(int(node.Left)+index), options)
			known = known && arg.State == ConstantKnown
			blocked = blocked || arg.Blocked || arg.State == ConstantFault
			values[index] = arg.Value
		}
		if blocked {
			return ConstantEvalResult{Blocked: true}
		}
		if node.Kind == ExprCall && !validCall {
			return ConstantEvalResult{Blocked: true}
		}
		if node.Kind == ExprCall && known {
			if value, ok := EvalConstBuiltinCall(callName, values); ok {
				return constantNumber(value)
			}
		}
	}
	return ConstantEvalResult{}
}

func constantNumber(value int) ConstantEvalResult {
	return ConstantEvalResult{Value: value, State: ConstantKnown}
}

func isIncrementOperator(op string) bool {
	switch op {
	case "++", "--", "++post", "--post":
		return true
	default:
		return false
	}
}

func EvalIntBinary(op string, left, right int) (int, bool) {
	switch op {
	case "+":
		return CheckedAdd(left, right)
	case "-":
		return CheckedSub(left, right)
	case "*":
		return CheckedMul(left, right)
	case "/":
		return CheckedDiv(left, right)
	case "%":
		return CheckedMod(left, right)
	case "<<":
		return CheckedShift(left, right, true)
	case ">>":
		if right >= 0 && right < strconv.IntSize {
			return left >> right, true
		}
	case "&":
		return left & right, true
	case "^":
		return left ^ right, true
	case "|":
		return left | right, true
	case "==":
		return BoolValue(left == right), true
	case "!=", "<>":
		return BoolValue(left != right), true
	case "<":
		return BoolValue(left < right), true
	case "<=":
		return BoolValue(left <= right), true
	case ">":
		return BoolValue(left > right), true
	case ">=":
		return BoolValue(left >= right), true
	case "&&":
		return BoolValue(left != 0 && right != 0), true
	case "||":
		return BoolValue(left != 0 || right != 0), true
	case "^^":
		return BoolValue((left != 0) != (right != 0)), true
	case "!&":
		return BoolValue(left == 0 || right == 0), true
	case "!|":
		return BoolValue(left == 0 && right == 0), true
	}
	return 0, false
}

func CheckedDiv(left, right int) (int, bool) {
	if right == 0 || left == MinInt() && right == -1 {
		return 0, false
	}
	return left / right, true
}

func CheckedMod(left, right int) (int, bool) {
	if right == 0 || left == MinInt() && right == -1 {
		return 0, false
	}
	return left % right, true
}

func MaxInt() int { return int(^uint(0) >> 1) }
func MinInt() int { return -MaxInt() - 1 }

func CheckedAdd(left, right int) (int, bool) {
	if right > 0 && left > MaxInt()-right || right < 0 && left < MinInt()-right {
		return 0, false
	}
	return left + right, true
}

func CheckedSub(left, right int) (int, bool) {
	if right > 0 && left < MinInt()+right || right < 0 && left > MaxInt()+right {
		return 0, false
	}
	return left - right, true
}

func CheckedMul(left, right int) (int, bool) {
	if left == 0 || right == 0 {
		return 0, true
	}
	if left == -1 && right == MinInt() || right == -1 && left == MinInt() {
		return 0, false
	}
	result := left * right
	if result/right != left {
		return 0, false
	}
	return result, true
}

func CheckedShift(left, right int, leftShift bool) (int, bool) {
	if !leftShift || right < 0 || right >= strconv.IntSize {
		return 0, false
	}
	result := left << right
	if result>>right != left {
		return 0, false
	}
	return result, true
}

func EvalConstBuiltinCall(name string, values []int) (int, bool) {
	switch builtinKey(name) {
	case "ABS":
		return constAbs(values)
	case "SIGN":
		return constSign(values)
	case "MAX", "MIN":
		return constMinMax(builtinKey(name), values)
	case "LIMIT":
		return constLimit(values)
	case "GETBIT":
		return constGetBit(values)
	case "INRANGE":
		return constInRange(values)
	case "SQRT":
		return constSqrt(values)
	case "CBRT":
		if len(values) == 1 && (values[0] == 0 || values[0] == 1) {
			return values[0], true
		}
	case "LOG", "LOG10":
		if len(values) == 1 && values[0] == 1 {
			return 0, true
		}
	case "EXPONENT":
		if len(values) == 1 && values[0] == 0 {
			return 1, true
		}
	case "POWER":
		return constPower(values)
	case "COLOR_FROMRGB":
		return constColorFromRGB(values)
	}
	return 0, false
}

func constAbs(values []int) (int, bool) {
	if len(values) != 1 || values[0] == MinInt() {
		return 0, false
	}
	if values[0] < 0 {
		return -values[0], true
	}
	return values[0], true
}

func constSign(values []int) (int, bool) {
	if len(values) != 1 {
		return 0, false
	}
	return BoolValue(values[0] > 0) - BoolValue(values[0] < 0), true
}

func constMinMax(name string, values []int) (int, bool) {
	if len(values) == 0 {
		return 0, false
	}
	result := values[0]
	for _, value := range values[1:] {
		if name == "MAX" {
			if value > result {
				result = value
			}
		} else if value < result {
			result = value
		}
	}
	return result, true
}

func constLimit(values []int) (int, bool) {
	if len(values) != 3 {
		return 0, false
	}
	if values[0] < values[1] {
		return values[1], true
	}
	if values[0] > values[2] {
		return values[2], true
	}
	return values[0], true
}

func constGetBit(values []int) (int, bool) {
	if len(values) != 2 || values[1] < 0 || values[1] > 63 {
		return 0, false
	}
	return (values[0] >> values[1]) & 1, true
}

func constInRange(values []int) (int, bool) {
	if len(values) != 3 {
		return 0, false
	}
	return BoolValue(values[0] >= values[1] && values[0] <= values[2]), true
}

func constSqrt(values []int) (int, bool) {
	if len(values) != 1 || values[0] < 0 {
		return 0, false
	}
	return int(math.Sqrt(float64(values[0]))), true
}

func constPower(values []int) (int, bool) {
	if len(values) != 2 {
		return 0, false
	}
	return exactPower(values[0], values[1])
}

func constColorFromRGB(values []int) (int, bool) {
	if len(values) != 3 {
		return 0, false
	}
	for _, value := range values {
		if value < 0 || value > 255 {
			return 0, false
		}
	}
	return values[0]<<16 | values[1]<<8 | values[2], true
}

func exactPower(base, exponent int) (int, bool) {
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
		result, ok = CheckedMul(result, base)
		if !ok || result < -(1<<53) || result > 1<<53 {
			return 0, false
		}
	}
	return result, true
}

func BoolValue(value bool) int {
	if value {
		return 1
	}
	return 0
}

func builtinKey(value string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
}
