package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func evalAbstractConversionBuiltin(name string, args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	switch name {
	case "TOSTR":
		return abstractToStr(args, abstractStringProfileFor(values))
	case "TOINT":
		return abstractToInt(args)
	case "ISNUMERIC":
		return abstractIsNumeric(args)
	case "GROUPMATCH", "NOSAMES", "ALLSAMES":
		return abstractGroupBuiltin(name, args)
	}
	return flowvalue.Unknown()
}

func abstractToStr(args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	if len(args) == 1 && args[0].IsConstant() &&
		(profile == abstractStringEmueraEM || args[0].Min >= 0) {
		return flowvalue.StringConstant(strconv.Itoa(args[0].Min))
	}
	return flowvalue.Unknown()
}

func abstractToInt(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 1 && args[0].Kind == flowvalue.StringValue {
		if value, ok := emueraToInt(args[0].Text); ok {
			return flowvalue.Constant(value)
		}
	}
	return flowvalue.Unknown()
}

func abstractIsNumeric(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 1 && args[0].Kind == flowvalue.StringValue {
		if value, ok := exactISNumeric(args[0].Text); ok {
			return flowvalue.Constant(flowir.BoolInt(value))
		}
	}
	return flowvalue.Unknown()
}

func abstractGroupBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	if result, known := abstractGroupRange(name, args); known {
		return result
	}
	switch name {
	case "GROUPMATCH":
		return abstractGroupMatch(args)
	case "ALLSAMES":
		return abstractAllSame(args)
	default:
		return abstractNoSame(args)
	}
}

func abstractGroupRange(name string, args []flowvalue.Value) (flowvalue.Value, bool) {
	if len(args) < 2 {
		return flowvalue.Unknown(), true
	}
	for _, arg := range args {
		if arg.Kind != args[0].Kind {
			return flowvalue.Unknown(), true
		}
		if arg.Kind == flowvalue.IntervalValue && !arg.IsConstant() {
			if name == "GROUPMATCH" {
				return flowvalue.Interval(0, len(args)-1), true
			}
			return flowvalue.Interval(0, 1), true
		}
	}
	return flowvalue.Unknown(), false
}

func sameAbstractValue(left, right flowvalue.Value) bool {
	if left.Kind == flowvalue.StringValue {
		return left.Text == right.Text
	}
	return left.Min == right.Min
}

func abstractGroupMatch(args []flowvalue.Value) flowvalue.Value {
	count := 0
	for _, arg := range args[1:] {
		if sameAbstractValue(args[0], arg) {
			count++
		}
	}
	return flowvalue.Constant(count)
}

func abstractAllSame(args []flowvalue.Value) flowvalue.Value {
	for _, arg := range args[1:] {
		if !sameAbstractValue(args[0], arg) {
			return flowvalue.Constant(0)
		}
	}
	return flowvalue.Constant(1)
}

func abstractNoSame(args []flowvalue.Value) flowvalue.Value {
	if args[0].Kind == flowvalue.StringValue {
		seen := make(map[string]struct{}, len(args))
		for _, arg := range args {
			if _, exists := seen[arg.Text]; exists {
				return flowvalue.Constant(0)
			}
			seen[arg.Text] = struct{}{}
		}
	} else {
		seen := make(map[int]struct{}, len(args))
		for _, arg := range args {
			if _, exists := seen[arg.Min]; exists {
				return flowvalue.Constant(0)
			}
			seen[arg.Min] = struct{}{}
		}
	}
	return flowvalue.Constant(1)
}

func evalAbstractStringBuiltin(name string, args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	profile := abstractStringProfileFor(values)
	switch name {
	case "STRCOUNT", "STRLENS", "STRLENSU", "CHARATU":
		return evalAbstractStringLengthBuiltin(name, args)
	case "STRFIND", "STRFINDU", "SUBSTRING", "SUBSTRINGU", "TOUPPER", "TOLOWER":
		return evalAbstractStringSliceBuiltin(name, args, profile)
	case "HTML_ESCAPE", "HTML_TOPLAINTEXT", "HTML_STRINGLEN", "HTML_STRINGLINES",
		"HTML_SUBSTRING", "GETDISPLAYLINE", "STRFORM", "ESCAPE":
		return evalAbstractMarkupBuiltin(name, args)
	default:
		return evalAbstractEncodingBuiltin(name, args)
	}
}

func evalAbstractStringLengthBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "STRCOUNT":
		return abstractStrCount(args)
	case "STRLENS":
		return abstractStrLen(args)
	case "STRLENSU":
		return abstractStrLenU(args)
	case "CHARATU":
		return abstractCharAtU(args)
	}
	return flowvalue.Unknown()
}

func abstractStrCount(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 2 || args[0].Kind != flowvalue.StringValue || args[1].Kind != flowvalue.StringValue || !literalRegex(args[1].Text) {
		return flowvalue.Unknown()
	}
	return flowvalue.Constant(strings.Count(args[0].Text, args[1].Text))
}

func abstractStrLen(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue || !asciiText(args[0].Text) {
		return flowvalue.Unknown()
	}
	return flowvalue.Constant(len(args[0].Text))
}

func abstractStrLenU(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	return flowvalue.Constant(len(utf16.Encode([]rune(args[0].Text))))
}

func abstractCharAtU(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 2 || args[0].Kind != flowvalue.StringValue || !args[1].IsConstant() {
		return flowvalue.Unknown()
	}
	units := utf16.Encode([]rune(args[0].Text))
	position := args[1].Min
	if position < 0 || position >= len(units) {
		return flowvalue.StringConstant("")
	}
	if units[position] < 0xd800 || units[position] > 0xdfff {
		return flowvalue.StringConstant(string(rune(units[position])))
	}
	return flowvalue.Unknown()
}

func evalAbstractStringSliceBuiltin(name string, args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	if name == "STRFIND" || name == "STRFINDU" {
		return evalAbstractStringFindBuiltin(name, args, profile)
	}
	return evalAbstractSubstringBuiltin(name, args, profile)
}

func evalAbstractStringFindBuiltin(name string, args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	switch name {
	case "STRFIND":
		return abstractStrFind(args, profile)
	case "STRFINDU":
		return abstractStrFindU(args, profile)
	}
	return flowvalue.Unknown()
}

func abstractFindStart(args []flowvalue.Value) (int, bool) {
	if len(args) == 2 {
		return 0, true
	}
	if len(args) == 3 && args[2].IsConstant() {
		return int(int32(args[2].Min)), true
	}
	return 0, false
}

func abstractStrFind(args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	if (len(args) != 2 && len(args) != 3) || args[0].Kind != flowvalue.StringValue || args[1].Kind != flowvalue.StringValue || !asciiText(args[0].Text) || !asciiText(args[1].Text) {
		return flowvalue.Unknown()
	}
	start, ok := abstractFindStart(args)
	if !ok {
		return flowvalue.Unknown()
	}
	if start < 0 {
		start = 0
	}
	if start >= len(args[0].Text) {
		return flowvalue.Constant(-1)
	}
	if !abstractSearchStableASCII(profile, args[0].Text) || !abstractSearchStableASCII(profile, args[1].Text) {
		return flowvalue.Unknown()
	}
	index := strings.Index(args[0].Text[start:], args[1].Text)
	if index < 0 {
		return flowvalue.Constant(-1)
	}
	return flowvalue.Constant(start + index)
}

func abstractStrFindU(args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	if (len(args) != 2 && len(args) != 3) || args[0].Kind != flowvalue.StringValue || args[1].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	start, ok := abstractFindStart(args)
	if !ok {
		return flowvalue.Unknown()
	}
	target := utf16.Encode([]rune(args[0].Text))
	if start < 0 || start >= len(target) {
		return flowvalue.Constant(-1)
	}
	if !abstractSearchStableASCII(profile, args[0].Text) || !abstractSearchStableASCII(profile, args[1].Text) {
		return flowvalue.Unknown()
	}
	index := indexUTF16(target[start:], utf16.Encode([]rune(args[1].Text)))
	if index < 0 {
		return flowvalue.Constant(-1)
	}
	return flowvalue.Constant(start + index)
}

func evalAbstractSubstringBuiltin(name string, args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	switch name {
	case "SUBSTRING":
		return abstractSubstring(args, true)
	case "SUBSTRINGU":
		return abstractSubstring(args, false)
	case "TOUPPER", "TOLOWER":
		return abstractStringCase(name, args, profile)
	}
	return flowvalue.Unknown()
}

func abstractSubstringArgs(args []flowvalue.Value) (int, int, bool) {
	if len(args) < 1 || len(args) > 3 || args[0].Kind != flowvalue.StringValue {
		return 0, 0, false
	}
	start, length := 0, -1
	if len(args) >= 2 {
		if !args[1].IsConstant() {
			return 0, 0, false
		}
		start = int(int32(args[1].Min))
	}
	if len(args) == 3 {
		if !args[2].IsConstant() {
			return 0, 0, false
		}
		length = int(int32(args[2].Min))
	}
	return start, length, true
}

func abstractSubstring(args []flowvalue.Value, ascii bool) flowvalue.Value {
	start, length, ok := abstractSubstringArgs(args)
	if !ok || ascii && !asciiText(args[0].Text) {
		return flowvalue.Unknown()
	}
	if ascii {
		return flowvalue.StringConstant(emueraASCIISubstring(args[0].Text, start, length))
	}
	units := emueraUTF16Substring(utf16.Encode([]rune(args[0].Text)), start, length)
	if text, ok := decodeUTF16String(units); ok {
		return flowvalue.StringConstant(text)
	}
	return flowvalue.Unknown()
}

func abstractStringCase(name string, args []flowvalue.Value, profile abstractStringProfile) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue || !asciiText(args[0].Text) {
		return flowvalue.Unknown()
	}
	if !abstractCaseStableASCII(profile, name, args[0].Text) {
		return flowvalue.Unknown()
	}
	if name == "TOUPPER" {
		return flowvalue.StringConstant(strings.ToUpper(args[0].Text))
	}
	return flowvalue.StringConstant(strings.ToLower(args[0].Text))
}

func evalAbstractMarkupBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "HTML_ESCAPE", "HTML_TOPLAINTEXT", "HTML_STRINGLEN", "HTML_STRINGLINES", "HTML_SUBSTRING":
		return evalAbstractHTMLBuiltin(name, args)
	default:
		return evalAbstractFormatBuiltin(name, args)
	}
}

func evalAbstractHTMLBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "HTML_ESCAPE":
		return abstractHTMLEscape(args)
	case "HTML_TOPLAINTEXT":
		return abstractHTMLPlainText(args)
	case "HTML_STRINGLEN":
		return abstractHTMLStringLen(args)
	case "HTML_STRINGLINES":
		return abstractHTMLStringLines(args)
	case "HTML_SUBSTRING":
		return abstractHTMLSubstring(args)
	}
	return flowvalue.Unknown()
}

func abstractHTMLEscape(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 1 && args[0].Kind == flowvalue.StringValue {
		return flowvalue.StringConstant(htmlEscape(args[0].Text))
	}
	return flowvalue.Unknown()
}

func abstractHTMLPlainText(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 1 && args[0].Kind == flowvalue.StringValue && !strings.ContainsAny(args[0].Text, "<&") {
		return args[0]
	}
	return flowvalue.Unknown()
}

func abstractHTMLStringLen(args []flowvalue.Value) flowvalue.Value {
	if (len(args) == 1 || len(args) == 2) && args[0].Kind == flowvalue.StringValue && args[0].Text == "" {
		return flowvalue.Constant(0)
	}
	return flowvalue.Unknown()
}

func abstractHTMLStringLines(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 2 && args[0].Kind == flowvalue.StringValue && args[0].Text == "" {
		return flowvalue.Constant(0)
	}
	return flowvalue.Unknown()
}

func abstractHTMLSubstring(args []flowvalue.Value) flowvalue.Value {
	if len(args) == 2 && args[0].Kind == flowvalue.StringValue && args[0].Text == "" {
		return flowvalue.StringConstant("")
	}
	return flowvalue.Unknown()
}

func evalAbstractFormatBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "GETDISPLAYLINE":
		return flowvalue.Unknown()
	case "STRFORM":
		if len(args) == 1 && args[0].Kind == flowvalue.StringValue && !strings.ContainsAny(args[0].Text, `{%\`) {
			return args[0]
		}
		return flowvalue.Unknown()
	case "ESCAPE":
		if len(args) == 1 && args[0].Kind == flowvalue.StringValue && regexEscapeIdentity(args[0].Text) {
			return args[0]
		}
		return flowvalue.Unknown()
	}
	return flowvalue.Unknown()
}

func abstractSTRFORM(args []flowvalue.Value, reader flowstate.Reader) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue || strings.ContainsAny(args[0].Text, `{%\`) {
		return flowvalue.Unknown()
	}
	if !strings.Contains(args[0].Text, "***") && !strings.Contains(args[0].Text, "+++") &&
		!strings.Contains(args[0].Text, "===") && !strings.Contains(args[0].Text, "///") &&
		!strings.Contains(args[0].Text, "$$$") {
		return args[0]
	}
	setting, ok := reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractIgnoreTripleSymbolFact))
	if !ok || !setting.IsConstant() {
		return flowvalue.Unknown()
	}
	if setting.Min != 0 {
		return args[0]
	}
	return flowvalue.Unknown()
}

func evalAbstractEncodingBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "CONVERT", "UNICODE", "UNICODEBYTE":
		return evalAbstractCodepointBuiltin(name, args)
	default:
		return evalAbstractEncodedValueBuiltin(name, args)
	}
}

func evalAbstractCodepointBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "CONVERT":
		return abstractConvert(args)
	case "UNICODE":
		return abstractUnicode(args)
	case "UNICODEBYTE":
		return abstractUnicodeByte(args)
	}
	return flowvalue.Unknown()
}

func abstractConvert(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 2 || !args[0].IsConstant() || !args[1].IsConstant() {
		return flowvalue.Unknown()
	}
	base := args[1].Min
	if base != 2 && base != 8 && base != 10 && base != 16 {
		return flowvalue.Unknown()
	}
	if base != 10 && args[0].Min < 0 {
		return flowvalue.StringConstant(strconv.FormatUint(uint64(args[0].Min), base))
	}
	return flowvalue.StringConstant(strconv.FormatInt(int64(args[0].Min), base))
}

func abstractUnicode(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 || !args[0].IsConstant() {
		return flowvalue.Unknown()
	}
	value := args[0].Min
	if unicodeControl(value) {
		return flowvalue.StringConstant("")
	}
	if value >= 0 && value <= 0xffff && (value < 0xd800 || value > 0xdfff) {
		return flowvalue.StringConstant(string(rune(value)))
	}
	return flowvalue.Unknown()
}

func abstractUnicodeByte(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue || args[0].Text == "" {
		return flowvalue.Unknown()
	}
	value, _ := utf8.DecodeRuneInString(args[0].Text)
	return flowvalue.Constant(int(value))
}

func evalAbstractEncodedValueBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "ENCODETOUNI":
		return abstractEncodeToUnicode(args)
	case "COLOR_FROMRGB":
		return abstractColorFromRGB(name, args)
	}
	return flowvalue.Unknown()
}

func abstractEncodeToUnicode(args []flowvalue.Value) flowvalue.Value {
	if (len(args) != 1 && len(args) != 2) || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	if args[0].Text == "" {
		return flowvalue.Constant(-1)
	}
	position, known := abstractUnicodePosition(args)
	if !known {
		return flowvalue.Unknown()
	}
	units := utf16.Encode([]rune(args[0].Text))
	if position < 0 || position >= len(units) || units[position] >= 0xdc00 && units[position] <= 0xdfff {
		return flowvalue.Unknown()
	}
	if units[position] < 0xd800 || units[position] > 0xdbff {
		return flowvalue.Constant(int(units[position]))
	}
	if position+1 >= len(units) || units[position+1] < 0xdc00 || units[position+1] > 0xdfff {
		return flowvalue.Unknown()
	}
	return flowvalue.Constant(int(utf16.DecodeRune(rune(units[position]), rune(units[position+1]))))
}

func abstractUnicodePosition(args []flowvalue.Value) (int, bool) {
	if len(args) == 1 {
		return 0, true
	}
	if !args[1].IsConstant() {
		return 0, false
	}
	return args[1].Min, true
}

func abstractColorFromRGB(name string, args []flowvalue.Value) flowvalue.Value {
	if !validBuiltinMethodCallCount(name, len(args)) {
		return flowvalue.Unknown()
	}
	exactArgs := make([]flowir.Expr, len(args))
	for i, arg := range args {
		if !arg.IsConstant() {
			return flowvalue.Interval(0, 0xffffff)
		}
		exactArgs[i] = flowir.IntExpr(arg.Min)
	}
	if value, ok := (flowir.CallExpr{Name: name, Args: exactArgs}).Eval(nil); ok {
		return flowvalue.Constant(value)
	}
	return flowvalue.Unknown()
}

func evalAbstractNumericBuiltin(name string, args []flowvalue.Value, bounded flowvalue.Value, hasBound bool) flowvalue.Value {
	if hasBound {
		return bounded
	}
	for _, arg := range args {
		if !arg.Known() {
			return flowvalue.Unknown()
		}
	}
	switch name {
	case "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER":
		return evalAbstractExactNumericBuiltin(name, args)
	case "ABS", "SIGN", "MAX", "MIN", "LIMIT", "RAND":
		return evalAbstractScalarBuiltin(name, args)
	default:
		return evalAbstractNumericQueryBuiltin(name, args)
	}
}

func evalAbstractExactNumericBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER":
		exactArgs := make([]flowir.Expr, len(args))
		for i, arg := range args {
			if !arg.IsConstant() {
				return flowvalue.Unknown()
			}
			exactArgs[i] = flowir.IntExpr(arg.Min)
		}
		if value, ok := (flowir.CallExpr{Name: name, Args: exactArgs}).Eval(nil); ok {
			return flowvalue.Constant(value)
		}
		return flowvalue.Unknown()
	}
	return flowvalue.Unknown()
}

func evalAbstractScalarBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "ABS":
		return abstractAbs(args)
	case "SIGN":
		return abstractSign(args)
	case "MAX":
		return abstractMinMax(args, true)
	case "MIN":
		return abstractMinMax(args, false)
	case "LIMIT":
		if len(args) != 3 || !args[1].IsConstant() || !args[2].IsConstant() || args[1].Min > args[2].Min {
			return flowvalue.Unknown()
		}
		low, high := args[1].Min, args[2].Min
		return flowvalue.Interval(clampInt(args[0].Min, low, high), clampInt(args[0].Max, low, high))
	case "RAND":
		if len(args) == 1 && args[0].Max > 0 {
			return flowvalue.Interval(0, args[0].Max-1)
		}
		if len(args) == 2 && args[1].Max > args[0].Min {
			return flowvalue.Interval(args[0].Min, args[1].Max-1)
		}
		return flowvalue.Unknown()
	}
	return flowvalue.Unknown()
}

func abstractAbs(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 || args[0].Min == flowir.IntMin() {
		return flowvalue.Unknown()
	}
	if args[0].Min >= 0 {
		return args[0]
	}
	if args[0].Max <= 0 {
		return flowvalue.Interval(-args[0].Max, -args[0].Min)
	}
	return flowvalue.Interval(0, flowvalue.Higher(-args[0].Min, args[0].Max))
}
func abstractSign(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 {
		return flowvalue.Unknown()
	}
	if args[0].Min == 0 && args[0].Max == 0 {
		return flowvalue.Constant(0)
	}
	if args[0].Min > 0 {
		return flowvalue.Constant(1)
	}
	if args[0].Max < 0 {
		return flowvalue.Constant(-1)
	}
	if args[0].Min == 0 {
		return flowvalue.Interval(0, 1)
	}
	if args[0].Max == 0 {
		return flowvalue.Interval(-1, 0)
	}
	return flowvalue.Interval(-1, 1)
}
func abstractMinMax(args []flowvalue.Value, maximum bool) flowvalue.Value {
	if len(args) == 0 {
		return flowvalue.Unknown()
	}
	low, high := args[0].Min, args[0].Max
	for _, arg := range args[1:] {
		if maximum {
			low, high = flowvalue.Higher(low, arg.Min), flowvalue.Higher(high, arg.Max)
		} else {
			low, high = flowvalue.Lower(low, arg.Min), flowvalue.Lower(high, arg.Max)
		}
	}
	return flowvalue.Interval(low, high)
}

func evalAbstractNumericQueryBuiltin(name string, args []flowvalue.Value) flowvalue.Value {
	switch name {
	case "GETPALAMLV", "GETEXPLV":
		return abstractLevelQuery(args)
	case "GETKEY", "GETKEYTRIGGERED":
		return abstractKeyQuery(args)
	case "GETBIT":
		return abstractBitQuery(args)
	case "INRANGE":
		return abstractInRangeQuery(args)
	}
	return flowvalue.Unknown()
}

func abstractLevelQuery(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 2 || args[1].Min < math.MinInt32 || args[1].Max > math.MaxInt32 {
		return flowvalue.Unknown()
	}
	if args[1].Max < 0 {
		return args[1]
	}
	return flowvalue.Interval(flowvalue.Lower(0, args[1].Min), args[1].Max)
}

func abstractKeyQuery(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 1 {
		return flowvalue.Unknown()
	}
	if args[0].Max < 0 || args[0].Min > 255 {
		return flowvalue.Constant(0)
	}
	return flowvalue.Interval(0, 1)
}

func abstractBitQuery(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 2 || !args[1].IsConstant() || args[1].Min < 0 || args[1].Min >= strconv.IntSize {
		return flowvalue.Unknown()
	}
	if args[0].IsConstant() {
		return flowvalue.Constant((args[0].Min >> args[1].Min) & 1)
	}
	return flowvalue.Interval(0, 1)
}

func abstractInRangeQuery(args []flowvalue.Value) flowvalue.Value {
	if len(args) != 3 {
		return flowvalue.Unknown()
	}
	if args[0].Max < args[1].Min || args[0].Min > args[2].Max {
		return flowvalue.Constant(0)
	}
	if args[0].Min >= args[1].Max && args[0].Max <= args[2].Min {
		return flowvalue.Constant(1)
	}
	return flowvalue.Interval(0, 1)
}
