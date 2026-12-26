package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strconv"
	"strings"
	"unicode/utf16"
)

func asciiText(text string) bool {
	for i := range len(text) {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}

func unicodeControl(value int) bool {
	return value >= 0 && value < 0x1f && value != '\n' && value != '\r' ||
		value >= 0x7f && value <= 0x9f
}

func htmlEscape(text string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		">", "&gt;",
		"<", "&lt;",
		`"`, "&quot;",
		"'", "&apos;",
	).Replace(text)
}

func regexEscapeIdentity(text string) bool {
	for i := range len(text) {
		c := text[i]
		if c != '_' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

func emueraASCIISubstring(text string, start, length int) string {
	if start >= len(text) || length == 0 {
		return ""
	}
	if length < 0 || length > len(text) {
		length = len(text)
	}
	if start <= 0 {
		if length == len(text) {
			return text
		}
		start = 0
	}
	if start+length > len(text) {
		length = len(text) - start
	}
	return text[start : start+length]
}

func emueraUTF16Substring(units []uint16, start, length int) []uint16 {
	if start >= len(units) || length == 0 {
		return nil
	}
	if length < 0 || length > len(units) {
		length = len(units)
	}
	if start <= 0 {
		if length == len(units) {
			return units
		}
		start = 0
	}
	if start+length > len(units) {
		length = len(units) - start
	}
	return units[start : start+length]
}

func decodeUTF16String(units []uint16) (string, bool) {
	for i := 0; i < len(units); i++ {
		switch {
		case units[i] >= 0xdc00 && units[i] <= 0xdfff:
			return "", false
		case units[i] >= 0xd800 && units[i] <= 0xdbff:
			if i+1 >= len(units) || units[i+1] < 0xdc00 || units[i+1] > 0xdfff {
				return "", false
			}
			i++
		}
	}
	return string(utf16.Decode(units)), true
}

func indexUTF16(text, sub []uint16) int {
	if len(sub) == 0 {
		return 0
	}
	for i := 0; i+len(sub) <= len(text); i++ {
		match := true
		for j := range sub {
			if text[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func emueraToInt(text string) (int, bool) {
	if text == "" {
		return 0, true
	}
	if strings.TrimSpace(text) != text {
		return 0, true
	}
	integer := text
	if dot := strings.IndexByte(text, '.'); dot >= 0 {
		integer = text[:dot]
		for _, r := range text[dot+1:] {
			if r < '0' || r > '9' {
				return 0, false
			}
		}
	}
	base := 10
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") || strings.HasPrefix(text, "0b") || strings.HasPrefix(text, "0B") {
		if separator := strings.IndexByte(text, '_'); separator >= 0 {
			base = 16
			if text[1] == 'b' || text[1] == 'B' {
				base = 2
			}
			if separator == 2 {
				return 0, true
			}
			if _, err := strconv.ParseUint(text[2:separator], base, 64); err == nil {
				return 0, true
			}
			return 0, false
		}
		if integer != text {
			return 0, false
		}
		base = 0
	}
	value, err := strconv.ParseInt(integer, base, 64)
	if err != nil {
		return 0, false
	}
	return int(value), true
}

func exactISNumeric(text string) (bool, bool) {
	if !asciiText(text) {
		return false, false
	}
	if text == "" {
		return false, true
	}
	start, ok := numericDigitStart(text)
	if !ok {
		return false, true
	}
	if numericRadixPrefix(text, start) {
		return false, false
	}
	end := decimalDigitsEnd(text, start)
	if end-start > 18 {
		return false, false
	}
	return numericDecimalSuffix(text, end)
}

func numericDigitStart(text string) (int, bool) {
	start := 0
	if text[0] == '+' || text[0] == '-' {
		start++
	}
	return start, start < len(text) && text[start] >= '0' && text[start] <= '9'
}

func numericRadixPrefix(text string, start int) bool {
	return text[start] == '0' && start+1 < len(text) && strings.ContainsRune("xXbB", rune(text[start+1]))
}

func decimalDigitsEnd(text string, start int) int {
	end := start
	for end < len(text) && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	return end
}

func numericDecimalSuffix(text string, start int) (bool, bool) {
	if start == len(text) {
		return true, true
	}
	if text[start] == 'e' || text[start] == 'E' || text[start] == 'p' || text[start] == 'P' {
		return false, false
	}
	if text[start] != '.' {
		return false, true
	}
	for i := start + 1; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false, true
		}
	}
	return true, true
}

func literalRegex(pattern string) bool {
	return pattern != "" && !strings.ContainsAny(pattern, `\\.^$|?*+()[]{}`)
}

func EvalAbstractBinary(op string, left, right flowvalue.Value) flowvalue.Value {
	if left.Kind == flowvalue.StringValue || right.Kind == flowvalue.StringValue {
		return evalAbstractStringBinary(op, left, right)
	}
	if !left.Known() || !right.Known() {
		return flowvalue.Unknown()
	}
	if left.IsConstant() && right.IsConstant() {
		if value, ok := runtimeWrappedBinary(op, left.Min, right.Min); ok {
			return flowvalue.Constant(value)
		}
		value, ok := flowir.EvalBinary(op, left.Min, right.Min)
		if ok {
			return flowvalue.Constant(value)
		}
		return flowvalue.Unknown()
	}
	switch op {
	case "+":
		return evalAbstractAdd(left, right)
	case "-":
		return evalAbstractSub(left, right)
	case "*":
		return evalAbstractMul(left, right)
	case "/":
		return evalAbstractDiv(left, right)
	case "%":
		return evalAbstractMod(left, right)
	case "&&":
		return evalAbstractAnd(left, right)
	case "||":
		return evalAbstractOr(left, right)
	case "^^", "!&", "!|":
		return evalAbstractLogical(op, left, right)
	case "==":
		return evalAbstractEqual(left, right, true)
	case "!=":
		return evalAbstractEqual(left, right, false)
	case "<":
		return evalAbstractLess(left, right, false)
	case "<=":
		return evalAbstractLess(left, right, true)
	case ">":
		return EvalAbstractBinary("<", right, left)
	case ">=":
		return EvalAbstractBinary("<=", right, left)
	}
	return flowvalue.Unknown()
}

func runtimeWrappedBinary(op string, left, right int) (int, bool) {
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

func evalAbstractStringBinary(op string, left, right flowvalue.Value) flowvalue.Value {
	if op == "*" {
		if left.Kind != flowvalue.StringValue {
			left, right = right, left
		}
		if left.Kind == flowvalue.StringValue && right.IsConstant() {
			if text, ok := pkvalue.RepeatString(left.Text, right.Min, flowvalue.MaxTrackedStringBytes); ok {
				return flowvalue.StringConstant(text)
			}
		}
		return flowvalue.Unknown()
	}
	if left.Kind != flowvalue.StringValue || right.Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	switch op {
	case "+":
		return concatAbstractStrings(left, right)
	case "==":
		return flowvalue.Constant(flowir.BoolInt(left.Text == right.Text))
	case "!=":
		return flowvalue.Constant(flowir.BoolInt(left.Text != right.Text))
	default:
		return flowvalue.Unknown()
	}
}

func concatAbstractStrings(left, right flowvalue.Value) flowvalue.Value {
	if left.Text == "" {
		return right
	}
	if right.Text == "" {
		return left
	}
	if len(left.Text) > flowvalue.MaxTrackedStringBytes-len(right.Text) {
		return flowvalue.Unknown()
	}
	return flowvalue.StringConstant(left.Text + right.Text)
}

func evalAbstractAdd(left, right flowvalue.Value) flowvalue.Value {
	min, minOK := flowir.AddChecked(left.Min, right.Min)
	max, maxOK := flowir.AddChecked(left.Max, right.Max)
	if !minOK || !maxOK {
		return flowvalue.Unknown()
	}
	return flowvalue.Interval(min, max)
}

func evalAbstractSub(left, right flowvalue.Value) flowvalue.Value {
	min, minOK := flowir.SubChecked(left.Min, right.Max)
	max, maxOK := flowir.SubChecked(left.Max, right.Min)
	if !minOK || !maxOK {
		return flowvalue.Unknown()
	}
	return flowvalue.Interval(min, max)
}

func abstractEndpointPairs(left, right flowvalue.Value) [4][2]int {
	return [4][2]int{
		{left.Min, right.Min}, {left.Min, right.Max},
		{left.Max, right.Min}, {left.Max, right.Max},
	}
}

func evalAbstractMul(left, right flowvalue.Value) flowvalue.Value {
	var values [4]int
	for i, pair := range abstractEndpointPairs(left, right) {
		value, ok := flowir.MulChecked(pair[0], pair[1])
		if !ok {
			return flowvalue.Unknown()
		}
		values[i] = value
	}
	return abstractEndpointInterval(values)
}

func abstractEndpointInterval(values [4]int) flowvalue.Value {
	min, max := values[0], values[0]
	for _, value := range values[1:] {
		min, max = flowvalue.Lower(min, value), flowvalue.Higher(max, value)
	}
	return flowvalue.Interval(min, max)
}

func evalAbstractDiv(left, right flowvalue.Value) flowvalue.Value {
	if right.Min <= 0 && right.Max >= 0 || left.Min == flowir.IntMin() && right.Min <= -1 && right.Max >= -1 {
		return flowvalue.Unknown()
	}
	var values [4]int
	for i, pair := range abstractEndpointPairs(left, right) {
		if pair[0] == flowir.IntMin() && pair[1] == -1 {
			return flowvalue.Unknown()
		}
		values[i] = pair[0] / pair[1]
	}
	return abstractEndpointInterval(values)
}

func evalAbstractMod(left, right flowvalue.Value) flowvalue.Value {
	if !right.IsConstant() || right.Min == 0 || right.Min == flowir.IntMin() {
		return flowvalue.Unknown()
	}
	if left.Min == flowir.IntMin() && right.Min == -1 {
		return flowvalue.Unknown()
	}
	bound := right.Min
	if bound < 0 {
		bound = -bound
	}
	bound--
	if left.Min >= 0 {
		return flowvalue.Interval(0, flowvalue.Lower(left.Max, bound))
	}
	if left.Max <= 0 {
		return flowvalue.Interval(flowvalue.Higher(left.Min, -bound), 0)
	}
	return flowvalue.Interval(flowvalue.Higher(left.Min, -bound), flowvalue.Lower(left.Max, bound))
}

func evalAbstractAnd(left, right flowvalue.Value) flowvalue.Value {
	if left.IsConstant() && left.Min == 0 || right.IsConstant() && right.Min == 0 {
		return flowvalue.Constant(0)
	}
	if (left.Min > 0 || left.Max < 0) && (right.Min > 0 || right.Max < 0) {
		return flowvalue.Constant(1)
	}
	return flowvalue.Unknown()
}

func evalAbstractOr(left, right flowvalue.Value) flowvalue.Value {
	if (left.Min > 0 || left.Max < 0) || (right.Min > 0 || right.Max < 0) {
		return flowvalue.Constant(1)
	}
	if left.IsConstant() && left.Min == 0 && right.IsConstant() && right.Min == 0 {
		return flowvalue.Constant(0)
	}
	return flowvalue.Unknown()
}

func evalAbstractLogical(op string, left, right flowvalue.Value) flowvalue.Value {
	leftFalse, leftTrue := flowvalue.AbstractTruth(left)
	rightFalse, rightTrue := flowvalue.AbstractTruth(right)
	canFalse, canTrue := abstractLogicalOutcomes(op, leftFalse, leftTrue, rightFalse, rightTrue)
	if canFalse != canTrue {
		return flowvalue.Constant(flowir.BoolInt(canTrue))
	}
	if canFalse && canTrue {
		return flowvalue.Interval(0, 1)
	}
	return flowvalue.Unknown()
}

func abstractLogicalOutcomes(op string, leftFalse, leftTrue, rightFalse, rightTrue bool) (bool, bool) {
	switch op {
	case "^^":
		return leftFalse && rightFalse || leftTrue && rightTrue,
			leftFalse && rightTrue || leftTrue && rightFalse
	case "!&":
		return leftTrue && rightTrue, leftFalse || rightFalse
	case "!|":
		return leftTrue || rightTrue, leftFalse && rightFalse
	default:
		return false, false
	}
}

func evalAbstractEqual(left, right flowvalue.Value, equal bool) flowvalue.Value {
	if left.Max < right.Min || right.Max < left.Min {
		return flowvalue.Constant(flowir.BoolInt(!equal))
	}
	if left.IsConstant() && right.IsConstant() {
		return flowvalue.Constant(flowir.BoolInt((left.Min == right.Min) == equal))
	}
	return flowvalue.Unknown()
}

func evalAbstractLess(left, right flowvalue.Value, inclusive bool) flowvalue.Value {
	if inclusive {
		if left.Max <= right.Min {
			return flowvalue.Constant(1)
		}
		if left.Min > right.Max {
			return flowvalue.Constant(0)
		}
		return flowvalue.Unknown()
	}
	if left.Max < right.Min {
		return flowvalue.Constant(1)
	}
	if left.Min >= right.Max {
		return flowvalue.Constant(0)
	}
	return flowvalue.Unknown()
}
