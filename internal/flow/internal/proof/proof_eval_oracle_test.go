package proof

import (
	"math/big"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

const proofFunctionContextFact = "$CONTEXT:FUNCTION"

func proofEvalID(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) flowvalue.Value {
	if arena == nil || !arena.Valid(id) {
		return unknown()
	}
	node := arena.NodeAt(id)
	symbol := func() string { return arena.SymbolValue(node.Symbol()) }
	switch node.Kind {
	case flowir.ExprInteger:
		return constant(node.Integer())
	case flowir.ExprString:
		return stringConstant(symbol())
	case flowir.ExprName:
		value, _ := state.LookupFact(flowstate.NewFactKey(flowir.Key(symbol())))
		return value
	case flowir.ExprArray:
		return proofEvalArray(arena, node, symbol(), state)
	case flowir.ExprUnary:
		return proofEvalUnary(symbol(), proofEvalID(arena, node.Left, state))
	case flowir.ExprBinary:
		return proofEvalShortCircuit(arena, node, symbol(), state)
	case flowir.ExprConditional:
		return proofEvalConditional(arena, node, state)
	case flowir.ExprCall:
		return proofEvalCall(arena, node, state)
	}
	return unknown()
}

func proofEvalArray(arena *flowir.Arena, node model.ExprNode, symbol string, state flowstate.Reader) flowvalue.Value {
	name := flowvalue.AbstractArrayPrefix + flowir.Key(symbol)
	for i := range int(node.Count) {
		index := proofEvalID(arena, arena.ArgumentAt(int(node.Left)+i), state)
		if !index.IsConstant() {
			return unknown()
		}
		name += ":" + strconv.Itoa(index.Min)
	}
	value, _ := state.LookupFact(flowstate.NewFactKey(name))
	return value
}

func proofEvalUnary(op string, value flowvalue.Value) flowvalue.Value {
	if !value.Known() {
		return unknown()
	}
	switch op {
	case "+":
		return value
	case "-":
		if value.Min != flowir.IntMin() && value.Max != flowir.IntMin() {
			return interval(-value.Max, -value.Min)
		}
	case "!":
		if value.IsConstant() {
			return constant(flowir.BoolInt(value.Min == 0))
		}
		if value.Max < 0 || value.Min > 0 {
			return constant(0)
		}
	case "~":
		return interval(^value.Max, ^value.Min)
	}
	return unknown()
}

func proofEvalShortCircuit(arena *flowir.Arena, node model.ExprNode, op string, state flowstate.Reader) flowvalue.Value {
	left := proofEvalID(arena, node.Left, state)
	leftFalse, leftTrue := flowvalue.AbstractTruth(left)
	if value, ok := proofShortCircuitValue(op, leftFalse, leftTrue); ok {
		return value
	}
	return proofEvalBinary(op, left, proofEvalID(arena, node.Right, state))
}

func proofShortCircuitValue(op string, leftFalse, leftTrue bool) (flowvalue.Value, bool) {
	switch op {
	case "&&":
		if leftFalse && !leftTrue {
			return constant(0), true
		}
	case "||":
		if leftTrue && !leftFalse {
			return constant(1), true
		}
	case "!&":
		if leftFalse && !leftTrue {
			return constant(1), true
		}
	case "!|":
		if leftTrue && !leftFalse {
			return constant(0), true
		}
	}
	return flowvalue.Value{}, false
}

func proofEvalConditional(arena *flowir.Arena, node model.ExprNode, state flowstate.Reader) flowvalue.Value {
	condition := proofEvalID(arena, node.Left, state)
	if condition.IsConstant() {
		if condition.Min != 0 {
			return proofEvalID(arena, node.Right, state)
		}
		return proofEvalID(arena, node.Third, state)
	}
	return flowvalue.JoinValue(proofEvalID(arena, node.Right, state), proofEvalID(arena, node.Third, state))
}

func proofEvalCall(arena *flowir.Arena, node model.ExprNode, state flowstate.Reader) flowvalue.Value {
	name := flowir.Key(arena.SymbolValue(node.Symbol()))
	if disabled, _ := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)); disabled.IsConstant() {
		return unknown()
	}
	if value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); ok {
		return value
	}
	args := arena.ArgSpan(node.Left, node.Count)
	if value, ok := proofEvalFunctionSummary(name, args, arena, state); ok {
		return value
	}
	if name == "GETDOINGFUNCTION" && len(args) == 0 {
		value, _ := state.LookupFact(flowstate.NewFactKey(proofFunctionContextFact))
		return value
	}
	if value, ok := proofEvalResourceCall(name, args, arena, state); ok {
		return value
	}
	if result, ok := proofExactMethodResult(name, len(args)); ok {
		return result
	}
	return proofEvalBuiltinCall(name, args, arena, state)
}

func proofEvalFunctionSummary(name string, args []model.ExprID, arena *flowir.Arena, state flowstate.Reader) (flowvalue.Value, bool) {
	summary, ok := state.LookupFact(flowstate.NewFactKey("$SUMMARY:" + name))
	if !ok || summary.Expression.ID == 0 {
		return flowvalue.Value{}, false
	}
	params := strings.Split(summary.Dependencies, "\x1f")
	if len(params) != len(args) {
		return flowvalue.Value{}, false
	}
	values := make(map[string]flowvalue.Value, len(params))
	for i, param := range params {
		if param == "" {
			continue
		}
		value := proofEvalID(arena, args[i], state)
		if !value.Tracked() {
			return flowvalue.Value{}, false
		}
		values[flowir.Key(param)] = value
	}
	return proofEvalID(summary.Expression.Arena, summary.Expression.ID, floweval.OverlayStateReader{Parent: state, Values: values}), true
}

func proofEvalBuiltinCall(name string, args []model.ExprID, arena *flowir.Arena, state flowstate.Reader) flowvalue.Value {
	bounded, hasBound := proofBoundedBuiltinResult(name, len(args))
	values := make([]flowvalue.Value, len(args))
	for i, arg := range args {
		values[i] = proofEvalID(arena, arg, state)
		if !values[i].Tracked() {
			if hasBound {
				return bounded
			}
			return unknown()
		}
	}
	if value, ok := proofEvalConstantBuiltin(name, values); ok {
		return value
	}
	if name == "TOSTR" && len(values) == 1 && values[0].IsConstant() && values[0].Min >= 0 {
		return stringConstant(strconv.Itoa(values[0].Min))
	}
	if name == "RAND" && len(values) == 1 && values[0].IsConstant() && values[0].Min > 0 {
		return interval(0, values[0].Min-1)
	}
	if hasBound {
		return bounded
	}
	return unknown()
}

func proofEvalConstantBuiltin(name string, values []flowvalue.Value) (flowvalue.Value, bool) {
	ints := make([]int, len(values))
	for i, value := range values {
		if !value.IsConstant() || !value.Known() {
			return flowvalue.Value{}, false
		}
		ints[i] = value.Min
	}
	result, ok := flowir.EvalConstBuiltinCall(name, ints)
	if !ok {
		return flowvalue.Value{}, false
	}
	return constant(result), true
}

func proofEvalResourceCall(name string, args []model.ExprID, arena *flowir.Arena, state flowstate.Reader) (flowvalue.Value, bool) {
	if len(args) == 0 || !proofValidBuiltinMethodCallCount(name, len(args)) {
		return unknown(), false
	}
	family, operation := floweval.ResourceOperation(name)
	if family == contracts.BuiltinResourceNone {
		return unknown(), false
	}
	resource, ok := floweval.ResourceStateKeyValueForProfile(family, proofEvalID(arena, args[0], state), flowcertificate.KernelProofProfile(state))
	if !ok {
		return unknown(), false
	}
	current, known := state.LookupFact(flowstate.NewFactKey(resource))
	switch operation {
	case contracts.BuiltinResourceExist:
		return proofEvalResourceExist(current, known), true
	case contracts.BuiltinResourceCreate:
		return proofEvalResourceCreate(current, known), true
	case contracts.BuiltinResourceRelease:
		return proofEvalResourceRelease(family, current, known), true
	}
	return unknown(), false
}

func proofEvalResourceExist(current flowvalue.Value, known bool) flowvalue.Value {
	if known && current.IsConstant() {
		return current
	}
	return interval(0, 1)
}

func proofEvalResourceCreate(current flowvalue.Value, known bool) flowvalue.Value {
	if known && current.IsConstant() {
		return constant(flowir.BoolInt(current.Min == 0))
	}
	return interval(0, 1)
}

func proofEvalResourceRelease(family contracts.BuiltinResourceFamily, current flowvalue.Value, known bool) flowvalue.Value {
	if family == contracts.BuiltinResourceMap || family == contracts.BuiltinResourceDataTable {
		return constant(1)
	}
	return proofEvalResourceExist(current, known)
}

func proofEvalBinary(op string, left, right flowvalue.Value) flowvalue.Value {
	if left.Kind == flowvalue.StringValue || right.Kind == flowvalue.StringValue {
		return proofEvalStringBinary(op, left, right)
	}
	if !left.Known() || !right.Known() {
		return unknown()
	}
	if left.IsConstant() && right.IsConstant() {
		if value, ok := proofIndependentCheckedIntBinary(op, left.Min, right.Min); ok {
			return constant(value)
		}
		return unknown()
	}
	return proofEvalIntervalBinary(op, left, right)
}

func proofEvalStringBinary(op string, left, right flowvalue.Value) flowvalue.Value {
	if left.Kind != flowvalue.StringValue || right.Kind != flowvalue.StringValue {
		return unknown()
	}
	switch op {
	case "+":
		return proofEvalStringConcat(left, right)
	case "==":
		return constant(flowir.BoolInt(left.Text == right.Text))
	case "!=", "<>":
		return constant(flowir.BoolInt(left.Text != right.Text))
	}
	return unknown()
}

func proofEvalStringConcat(left, right flowvalue.Value) flowvalue.Value {
	if left.Text == "" {
		return right
	}
	if right.Text == "" {
		return left
	}
	if len(left.Text) <= flowvalue.MaxTrackedStringBytes-len(right.Text) {
		return stringConstant(left.Text + right.Text)
	}
	return unknown()
}

func proofEvalIntervalBinary(op string, left, right flowvalue.Value) flowvalue.Value {
	switch op {
	case "+":
		return proofEvalIntervalAdd(left, right)
	case "-":
		return proofEvalIntervalSub(left, right)
	case "*":
		return proofEvalIntervalMul(left, right)
	case "/":
		return proofEvalIntervalDiv(left, right)
	case "%":
		return proofEvalIntervalModulo(left, right)
	case "&&", "||", "^^", "!&", "!|":
		return proofEvalIntervalLogical(op, left, right)
	case "==", "!=", "<>", "<", "<=":
		return proofEvalIntervalCompare(op, left, right)
	case ">":
		return proofEvalBinary("<", right, left)
	case ">=":
		return proofEvalBinary("<=", right, left)
	}
	return unknown()
}

func proofEvalIntervalAdd(left, right flowvalue.Value) flowvalue.Value {
	minimum, minOK := flowir.AddChecked(left.Min, right.Min)
	maximum, maxOK := flowir.AddChecked(left.Max, right.Max)
	if minOK && maxOK {
		return interval(minimum, maximum)
	}
	return unknown()
}

func proofEvalIntervalSub(left, right flowvalue.Value) flowvalue.Value {
	minimum, minOK := flowir.SubChecked(left.Min, right.Max)
	maximum, maxOK := flowir.SubChecked(left.Max, right.Min)
	if minOK && maxOK {
		return interval(minimum, maximum)
	}
	return unknown()
}

func proofEvalIntervalMul(left, right flowvalue.Value) flowvalue.Value {
	pairs := [4][2]int{{left.Min, right.Min}, {left.Min, right.Max}, {left.Max, right.Min}, {left.Max, right.Max}}
	values := [4]int{}
	for i, pair := range pairs {
		value, ok := flowir.MulChecked(pair[0], pair[1])
		if !ok {
			return unknown()
		}
		values[i] = value
	}
	return proofIntervalBounds(values)
}

func proofEvalIntervalDiv(left, right flowvalue.Value) flowvalue.Value {
	if right.Min <= 0 && right.Max >= 0 || left.Min == flowir.IntMin() && right.Min <= -1 && right.Max >= -1 {
		return unknown()
	}
	pairs := [4][2]int{{left.Min, right.Min}, {left.Min, right.Max}, {left.Max, right.Min}, {left.Max, right.Max}}
	values := [4]int{}
	for i, pair := range pairs {
		if pair[0] == flowir.IntMin() && pair[1] == -1 {
			return unknown()
		}
		values[i] = pair[0] / pair[1]
	}
	return proofIntervalBounds(values)
}

func proofIntervalBounds(values [4]int) flowvalue.Value {
	minimum, maximum := values[0], values[0]
	for _, value := range values[1:] {
		minimum, maximum = min(minimum, value), max(maximum, value)
	}
	return interval(minimum, maximum)
}

func proofEvalIntervalModulo(left, right flowvalue.Value) flowvalue.Value {
	if !right.IsConstant() || right.Min == 0 || right.Min == flowir.IntMin() {
		return unknown()
	}
	bound := right.Min
	if bound < 0 {
		bound = -bound
	}
	bound--
	if left.Min >= 0 {
		return interval(0, min(left.Max, bound))
	}
	if left.Max <= 0 {
		return interval(max(left.Min, -bound), 0)
	}
	return interval(max(left.Min, -bound), min(left.Max, bound))
}

func proofEvalIntervalLogical(op string, left, right flowvalue.Value) flowvalue.Value {
	leftFalse, leftTrue := flowvalue.AbstractTruth(left)
	rightFalse, rightTrue := flowvalue.AbstractTruth(right)
	canFalse, canTrue := proofEvalTruthTable(op, leftFalse, leftTrue, rightFalse, rightTrue)
	if canFalse != canTrue {
		return constant(flowir.BoolInt(canTrue))
	}
	if canFalse && canTrue {
		return interval(0, 1)
	}
	return unknown()
}

func proofEvalTruthTable(op string, leftFalse, leftTrue, rightFalse, rightTrue bool) (bool, bool) {
	switch op {
	case "&&":
		return leftFalse || rightFalse, leftTrue && rightTrue
	case "||":
		return leftFalse && rightFalse, leftTrue || rightTrue
	case "^^":
		return leftFalse && rightFalse || leftTrue && rightTrue, leftFalse && rightTrue || leftTrue && rightFalse
	case "!&":
		return leftTrue && rightTrue, leftFalse || rightFalse
	case "!|":
		return leftTrue || rightTrue, leftFalse && rightFalse
	}
	return false, false
}

func proofEvalIntervalCompare(op string, left, right flowvalue.Value) flowvalue.Value {
	switch op {
	case "==":
		if left.Max < right.Min || right.Max < left.Min {
			return constant(0)
		}
	case "!=", "<>":
		if left.Max < right.Min || right.Max < left.Min {
			return constant(1)
		}
	case "<":
		if left.Max < right.Min {
			return constant(1)
		}
		if left.Min >= right.Max {
			return constant(0)
		}
	case "<=":
		if left.Max <= right.Min {
			return constant(1)
		}
		if left.Min > right.Max {
			return constant(0)
		}
	}
	return unknown()
}

func proofIndependentCheckedIntBinary(op string, left, right int) (int, bool) {
	minimum := big.NewInt(-1 << 63)
	maximum := big.NewInt(1<<63 - 1)
	switch op {
	case "+":
		return proofCheckedBigResult(new(big.Int).Add(big.NewInt(int64(left)), big.NewInt(int64(right))), minimum, maximum)
	case "-":
		return proofCheckedBigResult(new(big.Int).Sub(big.NewInt(int64(left)), big.NewInt(int64(right))), minimum, maximum)
	case "*":
		return proofCheckedBigResult(new(big.Int).Mul(big.NewInt(int64(left)), big.NewInt(int64(right))), minimum, maximum)
	case "/":
		if right == 0 || left == flowir.IntMin() && right == -1 {
			return 0, false
		}
		return proofCheckedBigResult(new(big.Int).Quo(big.NewInt(int64(left)), big.NewInt(int64(right))), minimum, maximum)
	case "%":
		if right == 0 || left == flowir.IntMin() && right == -1 {
			return 0, false
		}
		return proofCheckedBigResult(new(big.Int).Rem(big.NewInt(int64(left)), big.NewInt(int64(right))), minimum, maximum)
	case "<<":
		if right < 0 || right >= 64 {
			return 0, false
		}
		return proofCheckedBigResult(new(big.Int).Lsh(big.NewInt(int64(left)), uint(right)), minimum, maximum)
	case ">>":
		if right < 0 || right >= 64 {
			return 0, false
		}
		return proofCheckedBigResult(new(big.Int).Rsh(big.NewInt(int64(left)), uint(right)), minimum, maximum)
	case "&":
		return int(int64(left) & int64(right)), true
	case "^":
		return int(int64(left) ^ int64(right)), true
	case "|":
		return int(int64(left) | int64(right)), true
	case "==":
		return flowir.BoolInt(left == right), true
	case "!=", "<>":
		return flowir.BoolInt(left != right), true
	case "<":
		return flowir.BoolInt(left < right), true
	case "<=":
		return flowir.BoolInt(left <= right), true
	case ">":
		return flowir.BoolInt(left > right), true
	case ">=":
		return flowir.BoolInt(left >= right), true
	case "&&":
		return flowir.BoolInt(left != 0 && right != 0), true
	case "||":
		return flowir.BoolInt(left != 0 || right != 0), true
	case "^^":
		return flowir.BoolInt((left != 0) != (right != 0)), true
	case "!&":
		return flowir.BoolInt(left == 0 || right == 0), true
	case "!|":
		return flowir.BoolInt(left == 0 && right == 0), true
	}
	return 0, false
}

func proofCheckedBigResult(value, minimum, maximum *big.Int) (int, bool) {
	if value.Cmp(minimum) < 0 || value.Cmp(maximum) > 0 {
		return 0, false
	}
	return int(value.Int64()), true
}

func proofBuiltinMethodArity(name string, count int) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 {
		return false
	}
	if counts := spec.CountContractsForSemantics(""); counts != nil {
		_, ok := counts[count]
		return ok
	}
	contract := spec.MethodContractForEngine("")
	return contract != nil && count >= contract.Min && (contract.Max < 0 || count <= contract.Max)
}

func proofValidBuiltinMethodCallCount(name string, count int) bool {
	if name == "DT_ROW_ADD" {
		return count == 4 || count >= 1 && count%2 == 1
	}
	if name == "DT_ROW_SET" {
		return count == 5 || count >= 2 && count%2 == 0
	}
	return proofBuiltinMethodArity(name, count)
}

func proofBoundedBuiltinResult(name string, count int) (flowvalue.Value, bool) {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return unknown(), false
	}
	result := spec.BoundedResult
	switch result.Arity {
	case contracts.BuiltinResultContractArity:
		if !proofValidBuiltinMethodCallCount(name, count) {
			return unknown(), false
		}
	case contracts.BuiltinResultRangeArity:
		if count < result.MinArgs || result.MaxArgs >= 0 && count > result.MaxArgs {
			return unknown(), false
		}
	default:
		return unknown(), false
	}
	return interval(result.ValueMin, result.ValueMax), true
}

func proofExactMethodResult(name string, count int) (flowvalue.Value, bool) {
	if name == "SETVAR" || name == "VARSETEX" {
		return unknown(), false
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return unknown(), false
	}
	result := spec.ExactResult
	switch result.Arity {
	case contracts.BuiltinResultContractArity:
		if !proofValidBuiltinMethodCallCount(name, count) {
			return unknown(), false
		}
	case contracts.BuiltinResultRangeArity:
		if count < result.MinArgs || result.MaxArgs >= 0 && count > result.MaxArgs {
			return unknown(), false
		}
	default:
		return unknown(), false
	}
	return interval(result.ValueMin, result.ValueMax), true
}

func proofSummaryValue(source, dependencies string) flowvalue.Value {
	operand := newOperandIR(source)
	value := constant(0)
	value.Expression = flowir.ExprRef{Arena: operand.arena, ID: operand.expression}
	value.Dependencies = dependencies
	return value
}
