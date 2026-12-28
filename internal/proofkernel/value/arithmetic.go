package value

import (
	"strconv"
	"strings"
)

const (
	StringRepeatLimit     = 10000
	MaxTrackedStringBytes = 4096
)

func MaxInt() int { return int(^uint(0) >> 1) }
func MinInt() int { return -MaxInt() - 1 }

func CheckedAdd(left, right int) (int, bool) {
	if right > 0 && left > MaxInt()-right || right < 0 && left < MinInt()-right {
		return 0, false
	}
	return left + right, true
}

func CheckedSub(left, right int) (int, bool) {
	if right < 0 && left > MaxInt()+right || right > 0 && left < MinInt()+right {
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
	return result, result/right == left
}

// WrappedIntBinary evaluates exact integer operations with runtime semantics.
func WrappedIntBinary(op string, left, right int) (int, bool) {
	var result int64
	switch op {
	case "+":
		result = int64(left) + int64(right)
	case "-":
		result = int64(left) - int64(right)
	case "*":
		result = int64(left) * int64(right)
	default:
		return 0, false
	}
	return int(result), int64(int(result)) == result
}

func IntBinary(op string, left, right int) (int, bool) {
	operation, ok := intBinaryOperations[op]
	if !ok {
		return 0, false
	}
	return operation(left, right)
}

var intBinaryOperations = map[string]func(int, int) (int, bool){
	"+": CheckedAdd, "-": CheckedSub, "*": CheckedMul, "/": intDivide, "%": intRemainder,
	"==": intEqual, "!=": intNotEqual, "<": intLess, "<=": intLessEqual,
	">": intGreater, ">=": intGreaterEqual, "&&": intAnd, "||": intOr, "^^": intXor,
	"!&": intNand, "!|": intNor, "&": intBitAnd, "|": intBitOr, "^": intBitXor,
	"<<": intShiftLeft, ">>": intShiftRight,
}

func validIntDivision(left, right int) bool { return right != 0 && (left != MinInt() || right != -1) }
func intDivide(left, right int) (int, bool) {
	if !validIntDivision(left, right) {
		return 0, false
	}
	return left / right, true
}
func intRemainder(left, right int) (int, bool) {
	if !validIntDivision(left, right) {
		return 0, false
	}
	return left % right, true
}
func boolean(value bool) int {
	if value {
		return 1
	}
	return 0
}
func intEqual(left, right int) (int, bool)        { return boolean(left == right), true }
func intNotEqual(left, right int) (int, bool)     { return boolean(left != right), true }
func intLess(left, right int) (int, bool)         { return boolean(left < right), true }
func intLessEqual(left, right int) (int, bool)    { return boolean(left <= right), true }
func intGreater(left, right int) (int, bool)      { return boolean(left > right), true }
func intGreaterEqual(left, right int) (int, bool) { return boolean(left >= right), true }
func intAnd(left, right int) (int, bool)          { return boolean(left != 0 && right != 0), true }
func intOr(left, right int) (int, bool)           { return boolean(left != 0 || right != 0), true }
func intXor(left, right int) (int, bool)          { return boolean((left != 0) != (right != 0)), true }
func intNand(left, right int) (int, bool)         { return boolean(left == 0 || right == 0), true }
func intNor(left, right int) (int, bool)          { return boolean(left == 0 && right == 0), true }
func intBitAnd(left, right int) (int, bool)       { return left & right, true }
func intBitOr(left, right int) (int, bool)        { return left | right, true }
func intBitXor(left, right int) (int, bool)       { return left ^ right, true }

// Shift64 follows the runtime's signed 64-bit shifts and masks the count to six bits.
func Shift64(left, right int64, leftShift bool) int64 {
	count := uint(right & 63)
	if leftShift {
		return left << count
	}
	return left >> count
}

func Shift(left, right int, leftShift bool) (int, bool) {
	result := Shift64(int64(left), int64(right), leftShift)
	return int(result), int64(int(result)) == result
}

func intShiftLeft(left, right int) (int, bool) {
	return Shift(left, right, true)
}

func intShiftRight(left, right int) (int, bool) {
	return Shift(left, right, false)
}

func ResourceResult(effect, transfer string, current Value) Value {
	switch transfer {
	case "resource-exist":
		if current.Constant() {
			return current
		}
	case "resource-create", "resource-conditional-create":
		if current.Constant() {
			return Constant(boolean(current.Min == 0))
		}
	case "resource-release":
		if effect == "map" || effect == "datatable" {
			return Constant(1)
		}
		if current.Constant() {
			return current
		}
	}
	return Interval(0, 1)
}

func Unary(op string, value Value) Value {
	if !value.Known() {
		return Unknown()
	}
	switch op {
	case "+":
		return value
	case "-":
		if value.Min != MinInt() && value.Max != MinInt() {
			return Interval(-value.Max, -value.Min)
		}
	case "!":
		if value.Constant() {
			return Constant(boolean(value.Min == 0))
		}
		if value.Max < 0 || value.Min > 0 {
			return Constant(0)
		}
	case "~":
		return Interval(^value.Max, ^value.Min)
	}
	return Unknown()
}

func Binary(op string, left, right Value) Value {
	if left.Kind == StringValue || right.Kind == StringValue {
		return StringBinary(op, left, right)
	}
	if value, ok := logicalBinary(op, left, right); ok {
		return value
	}
	if !left.Known() || !right.Known() {
		return Unknown()
	}
	if left.Constant() && right.Constant() {
		value, ok := IntBinary(op, left.Min, right.Min)
		if ok {
			return Constant(value)
		}
		return Unknown()
	}
	return intervalBinary(op, left, right)
}

func StringBinary(op string, left, right Value) Value {
	if op == "*" {
		if left.Kind != StringValue {
			left, right = right, left
		}
		if left.Kind == StringValue && right.Constant() {
			if text, ok := RepeatString(left.Text, right.Min, MaxTrackedStringBytes); ok {
				return String(text)
			}
		}
		return Unknown()
	}
	if left.Kind != StringValue || right.Kind != StringValue {
		return Unknown()
	}
	if op == "+" {
		return concatStrings(left, right)
	}
	if op == "==" {
		return Constant(boolean(left.Text == right.Text))
	}
	if op == "!=" {
		return Constant(boolean(left.Text != right.Text))
	}
	return Unknown()
}

func RepeatString(value string, count, maxBytes int) (string, bool) {
	if count < 0 || count >= StringRepeatLimit || maxBytes < 0 {
		return "", false
	}
	if count != 0 && len(value) > maxBytes/count {
		return "", false
	}
	return strings.Repeat(value, count), true
}

func concatStrings(left, right Value) Value {
	if left.Text == "" {
		return right
	}
	if right.Text == "" {
		return left
	}
	if len(left.Text) <= MaxTrackedStringBytes-len(right.Text) {
		return String(left.Text + right.Text)
	}
	return Unknown()
}

func logicalBinary(op string, left, right Value) (Value, bool) {
	if op == "&&" {
		return andBinary(left, right)
	}
	if op == "||" {
		return orBinary(left, right)
	}
	if op == "^^" || op == "!&" || op == "!|" {
		return compoundLogicalBinary(op, left, right)
	}
	return Unknown(), false
}
func nonzero(value Value) bool { return value.Known() && (value.Min > 0 || value.Max < 0) }
func truth(value Value) (canFalse, canTrue bool) {
	if !value.Known() {
		return true, true
	}
	return value.Min <= 0 && value.Max >= 0, value.Min < 0 || value.Max > 0
}
func andBinary(left, right Value) (Value, bool) {
	if left.Constant() && left.Min == 0 || right.Constant() && right.Min == 0 {
		return Constant(0), true
	}
	if nonzero(left) && nonzero(right) {
		return Constant(1), true
	}
	return Unknown(), false
}
func orBinary(left, right Value) (Value, bool) {
	if nonzero(left) || nonzero(right) {
		return Constant(1), true
	}
	if left.Constant() && left.Min == 0 && right.Constant() && right.Min == 0 {
		return Constant(0), true
	}
	return Unknown(), false
}
func compoundLogicalBinary(op string, left, right Value) (Value, bool) {
	leftFalse, leftTrue := truth(left)
	rightFalse, rightTrue := truth(right)
	canFalse, canTrue := compoundLogicalTruth(op, leftFalse, leftTrue, rightFalse, rightTrue)
	if canFalse != canTrue {
		return Constant(boolean(canTrue)), true
	}
	if canFalse {
		return Interval(0, 1), true
	}
	return Unknown(), false
}
func compoundLogicalTruth(op string, leftFalse, leftTrue, rightFalse, rightTrue bool) (bool, bool) {
	if op == "^^" {
		return leftFalse && rightFalse || leftTrue && rightTrue, leftFalse && rightTrue || leftTrue && rightFalse
	}
	if op == "!&" {
		return leftTrue && rightTrue, leftFalse || rightFalse
	}
	return leftTrue || rightTrue, leftFalse && rightFalse
}

func intervalBinary(op string, left, right Value) Value {
	if op == ">" {
		return intervalBinary("<", right, left)
	}
	if op == ">=" {
		return intervalBinary("<=", right, left)
	}
	if operation, ok := intervalOperations[op]; ok {
		return operation(left, right)
	}
	return Unknown()
}

var intervalOperations = map[string]func(Value, Value) Value{"<<": intervalShiftLeft, "+": intervalAdd, "-": intervalSub, "*": intervalMul, "/": intervalDiv, "%": intervalMod, "==": intervalEqual, "!=": intervalNotEqual, "<": intervalLess, "<=": intervalLessEqual}

func intervalShiftLeft(left, right Value) Value {
	if !right.Constant() {
		return Unknown()
	}
	count := uint(right.Min) & 63
	if count >= strconv.IntSize-1 {
		return Unknown()
	}
	factor := 1 << count
	lo, lok := CheckedMul(left.Min, factor)
	hi, hok := CheckedMul(left.Max, factor)
	if !lok || !hok {
		return Unknown()
	}
	return Interval(lo, hi)
}

func intervalAdd(left, right Value) Value {
	minimum, minOK := CheckedAdd(left.Min, right.Min)
	maximum, maxOK := CheckedAdd(left.Max, right.Max)
	if minOK && maxOK {
		return Interval(minimum, maximum)
	}
	return Unknown()
}
func intervalSub(left, right Value) Value {
	minimum, minOK := CheckedSub(left.Min, right.Max)
	maximum, maxOK := CheckedSub(left.Max, right.Min)
	if minOK && maxOK {
		return Interval(minimum, maximum)
	}
	return Unknown()
}
func intervalCorners(left, right Value) [4][2]int {
	return [4][2]int{{left.Min, right.Min}, {left.Min, right.Max}, {left.Max, right.Min}, {left.Max, right.Max}}
}
func intervalMul(left, right Value) Value {
	values, ok := intervalCornerValues(intervalCorners(left, right), CheckedMul)
	if !ok {
		return Unknown()
	}
	return intervalValues(values)
}
func intervalDiv(left, right Value) Value {
	if right.Min <= 0 && right.Max >= 0 || left.Min == MinInt() && right.Min <= -1 && right.Max >= -1 {
		return Unknown()
	}
	values, ok := intervalCornerValues(intervalCorners(left, right), checkedDiv)
	if !ok {
		return Unknown()
	}
	return intervalValues(values)
}
func checkedDiv(left, right int) (int, bool) {
	if left == MinInt() && right == -1 {
		return 0, false
	}
	return left / right, true
}
func intervalCornerValues(corners [4][2]int, operation func(int, int) (int, bool)) ([4]int, bool) {
	var values [4]int
	for i, pair := range corners {
		value, ok := operation(pair[0], pair[1])
		if !ok {
			return values, false
		}
		values[i] = value
	}
	return values, true
}
func intervalValues(values [4]int) Value {
	minimum, maximum := values[0], values[0]
	for _, value := range values[1:] {
		if value < minimum {
			minimum = value
		}
		if value > maximum {
			maximum = value
		}
	}
	return Interval(minimum, maximum)
}
func intervalMod(left, right Value) Value {
	if !right.Constant() || right.Min == 0 || right.Min == MinInt() || left.Min == MinInt() && right.Min == -1 {
		return Unknown()
	}
	bound := right.Min
	if bound < 0 {
		bound = -bound
	}
	bound--
	if left.Min >= 0 {
		return Interval(0, min(left.Max, bound))
	}
	if left.Max <= 0 {
		return Interval(max(left.Min, -bound), 0)
	}
	return Interval(max(left.Min, -bound), min(left.Max, bound))
}
func intervalsDisjoint(left, right Value) bool { return left.Max < right.Min || right.Max < left.Min }
func intervalEqual(left, right Value) Value {
	if intervalsDisjoint(left, right) {
		return Constant(0)
	}
	return Unknown()
}
func intervalNotEqual(left, right Value) Value {
	if intervalsDisjoint(left, right) {
		return Constant(1)
	}
	return Unknown()
}
func intervalLess(left, right Value) Value {
	if left.Max < right.Min {
		return Constant(1)
	}
	if left.Min >= right.Max {
		return Constant(0)
	}
	return Unknown()
}
func intervalLessEqual(left, right Value) Value {
	if left.Max <= right.Min {
		return Constant(1)
	}
	if left.Min > right.Max {
		return Constant(0)
	}
	return Unknown()
}

func min(left, right int) int {
	if left < right {
		return left
	}
	return right
}
func max(left, right int) int {
	if left > right {
		return left
	}
	return right
}
