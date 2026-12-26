package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func literalReductionPrefixSafe(c ExprCertificate, id uint32, state []uint8, restructure bool) (safe bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	index := int(id) * 2
	if !restructure {
		index++
	}
	switch state[index] {
	case 1, 3:
		return false
	case 2:
		return true
	}
	state[index] = 1
	defer func() {
		state[index] = 3
		if safe {
			state[index] = 2
		}
	}()
	node := c.Nodes[id]
	var children []uint32
	switch node.Kind {
	case ExprInteger, ExprString, ExprFact:
		return true
	case ExprUnary, ExprSubstitution:
		children = []uint32{node.Left}
	case ExprBinary:
		children = []uint32{node.Left, node.Right}
		if !restructure {
			if value, known := literalReductionInt(c, node.Left); known && skippedBinaryRight(node.Symbol, Constant(value)) {
				children = children[:1]
			}
		}
	case ExprConditional:
		children = []uint32{node.Left, node.Right, node.Third}
		if !restructure {
			if value, known := literalReductionInt(c, node.Left); known {
				if value != 0 {
					children = children[:2]
				} else {
					children = []uint32{node.Left, node.Third}
				}
			}
		}
	case ExprArray:
		var ok bool
		children, ok = nodeArgs(c, node)
		if !ok {
			return false
		}
	case ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		if node.Provenance == SummaryProvenance {
			if !validZeroDivisionCallNodeAt(c, id, node) {
				return false
			}
			children = args
		} else if restructure {
			children, ok = loadTimeReductionArguments(c, id, node, args)
			if !ok {
				return false
			}
		} else {
			children = args
			if (key(node.Symbol) == "GETNUM" || key(node.Symbol) == "ERDNAME") && len(args) > 1 {
				children = args[1:]
			}
		}
	default:
		return false
	}
	for index, child := range children {
		if child == 0 && node.Kind == ExprCall && xmlGetOmittedOutput(c, node, index) {
			continue
		}
		childRestructure := restructure
		if restructure && node.Kind == ExprCall && (key(node.Symbol) == "GETNUM" || key(node.Symbol) == "ERDNAME") && index > 0 {
			childRestructure = false
		}
		if !literalReductionPrefixSafe(c, child, state, childRestructure) {
			return false
		}
		if node.Kind == ExprArray && restructure && literalArraySelectorIssue(c, node, child) != noReductionIssue {
			return false
		}
	}
	if node.Kind == ExprArray && restructure && !literalArrayReductionComplete(c, node) {
		return false
	}
	if node.Kind == ExprBinary && literalStringRepeatFails(c, node) {
		return false
	}
	if node.Kind == ExprBinary && (node.Symbol == "/" || node.Symbol == "%") {
		left, leftKnown := literalReductionInt(c, node.Left)
		right, rightKnown := literalReductionInt(c, node.Right)
		if leftKnown && rightKnown {
			return right != 0 && (left != minInt() || right != -1)
		}
		return restructure && literalReductionHasMutableArgument(c, []uint32{node.Left, node.Right})
	}
	if node.Kind == ExprCall && node.Provenance != BuiltinProvenance && !restructure {
		return false
	}
	if node.Kind != ExprCall || node.Provenance != BuiltinProvenance {
		return true
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	switch key(node.Symbol) {
	case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE":
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		var values [3]int
		if len(args) > len(values) {
			return false
		}
		for i, arg := range args {
			value, known := literalReductionInt(c, arg)
			if !known {
				return false
			}
			values[i] = value
		}
		switch key(node.Symbol) {
		case "ABS":
			return len(args) == 1 && values[0] != minInt()
		case "SQRT", "CBRT":
			return len(args) == 1 && values[0] >= 0
		case "LOG", "LOG10":
			return len(args) == 1 && values[0] > 0
		case "EXPONENT":
			return len(args) == 1 && values[0] < 44
		case "POWER":
			return len(args) == 2 && !builtinPowerOverflows(values[0], values[1])
		case "GETBIT":
			return len(args) == 2 && values[1] >= 0 && values[1] <= 63
		case "BARSTR":
			return len(args) == 3 && values[1] > 0 && values[2] > 0 && values[2] < 100
		case "UNICODE":
			return len(args) == 1 && values[0] >= 0 && values[0] <= 0xffff
		}
		return false
	case "UNICODEBYTE":
		if len(args) != 1 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		value, known := literalReductionString(c, args[0])
		return known && value != ""
	case "STRFORM":
		if len(args) != 1 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		format, ok := literalReductionString(c, args[0])
		return ok && !strings.ContainsAny(format, "{}%\\@")
	case "REPLACE":
		if !restructure {
			return false
		}
		if len(args) == 4 {
			return c.Profile == EngineEmueraEM && certificatePrefixCompletes(c, args[3])
		}
		if len(args) != 3 {
			return false
		}
		if c.Profile == EngineEmueraEM {
			return true
		}
		if literalReductionHasMutableArgument(c, args) {
			return true
		}
		for _, arg := range args {
			if arg == 0 || int(arg) >= len(c.Nodes) {
				return false
			}
			child := c.Nodes[arg]
			if child.Kind != ExprCall || child.Provenance != BuiltinProvenance || key(child.Symbol) != "TOSTR" {
				continue
			}
			operands, ok := nodeArgs(c, child)
			if ok && len(operands) == 1 && literalReductionHasMutableArgument(c, operands) {
				return true
			}
		}
		return builtinCertificateCompletes(c, id, node)
	case "STRCOUNT":
		if len(args) != 2 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		pattern, ok := literalReductionString(c, args[1])
		return ok && literalReductionRegexSafe(pattern)
	case "TOSTR", "MONEYSTR":
		if len(args) < 2 {
			return true
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		format, ok := literalReductionString(c, args[1])
		return ok && literalReductionFormatSafe(format)
	case "CONVERT":
		if len(args) != 2 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		if !literalZeroExpression(c, args[1], make([]bool, len(c.Nodes))) {
			return false
		}
		base, ok := verifyRoot(c, args[1])
		return ok && base.Constant() && (base.Min == 2 || base.Min == 8 || base.Min == 10 || base.Min == 16)
	case "COLOR_FROMRGB":
		if len(args) != 3 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		for _, arg := range args {
			value, known := literalReductionInt(c, arg)
			if !known || value < 0 || value > 255 {
				return false
			}
		}
		return true
	case "COLOR_FROMNAME":
		if len(args) != 1 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		name, known := literalReductionString(c, args[0])
		return known && OrdinalIgnoreCaseFold(name) != "TRANSPARENT"
	case "ENCODETOUNI":
		if len(args) < 1 || len(args) > 2 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		value, known := literalReductionString(c, args[0])
		if !known || !utf8.ValidString(value) {
			return false
		}
		if value == "" {
			return true
		}
		position := 0
		if len(args) == 2 && args[1] != 0 {
			position, known = literalReductionInt(c, args[1])
			if !known {
				return false
			}
		}
		units := utf16.Encode([]rune(value))
		return position >= 0 && position < len(units) && (units[position] < 0xdc00 || units[position] > 0xdfff)
	case "GETNUM", "ERDNAME":
		return restructure && zeroDivisionKnownMetadataCall(c, node, key(node.Symbol))
	case "MATCH", "CMATCH":
		return restructure
	case "STRJOIN":
		return restructure && len(args) > 0 && (literalReductionHasMutableArgument(c, args[:1]) || builtinCertificateCompletes(c, id, node))
	case "FINDELEMENT", "FINDLASTELEMENT":
		return restructure && len(args) > 0 && literalReductionHasMutableArgument(c, args[:1])
	case "MAX", "MIN", "LIMIT":
		return restructure
	case "STRFIND", "STRFINDU":
		if len(args) < 2 || len(args) > 3 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		target, known := literalReductionString(c, args[0])
		word, wordKnown := literalReductionString(c, args[1])
		if !known || !wordKnown || !verifierASCII(target) || !utf8.ValidString(word) {
			return false
		}
		if len(args) == 2 || args[2] == 0 {
			return true
		}
		start, known := literalReductionInt(c, args[2])
		return known && start >= 0 && start <= len(target)
	case "RAND":
		return restructure
	case "STRLENS", "STRLENSU":
		if len(args) != 1 {
			return false
		}
		if restructure && literalReductionHasMutableArgument(c, args) {
			return true
		}
		value, known := literalReductionString(c, args[0])
		return known && utf8.ValidString(value) && (key(node.Symbol) == "STRLENSU" || verifierASCII(value))
	default:
		if !restructure {
			return false
		}
		if builtinSkipsReduction(c.Profile, key(node.Symbol)) || builtinCertificateCompletes(c, id, node) {
			return true
		}
		values := make([]Value, len(args))
		for i, arg := range args {
			if !literalZeroExpression(c, arg, make([]bool, len(c.Nodes))) {
				return false
			}
			value, valid := verifyRoot(c, arg)
			if !valid {
				return false
			}
			values[i] = value
		}
		value, valid := BuiltinResultForProfile(c.Profile, key(node.Symbol), values)
		return valid && value.Tracked()
	}
}

func literalReductionInt(c ExprCertificate, id uint32) (int, bool) {
	if !literalZeroExpression(c, id, make([]bool, len(c.Nodes))) {
		return 0, false
	}
	value, ok := verifyRoot(c, id)
	return value.Min, ok && value.Kind == IntegerValue && value.Constant()
}

type literalReductionIssue uint8

const (
	noReductionIssue literalReductionIssue = iota
	zeroReductionIssue
	otherReductionIssue
	overflowReductionIssue
	unknownReductionIssue
)

// HasLegacyGetbitParseFailure recognizes legacy GETBIT index validation during parsing.
func HasLegacyGetbitParseFailure(c ExprCertificate) bool {
	if c.Profile != EngineEmuera1824 && c.Profile != EngineCommon {
		return false
	}
	root := c.Root
	if c.SourceRoot != 0 {
		root = c.SourceRoot
	}
	source := c
	source.Root = root
	if c.Source == "" || root == 0 || !verifySourceExpression(c.Source, source) {
		return false
	}
	seen := make([]bool, len(c.Nodes))
	stack := []uint32{root}
	for len(stack) != 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if id == 0 || int(id) >= len(c.Nodes) || seen[id] {
			continue
		}
		seen[id] = true
		node := c.Nodes[id]
		switch node.Kind {
		case ExprUnary, ExprSubstitution:
			stack = append(stack, node.Left)
		case ExprBinary:
			stack = append(stack, node.Left, node.Right)
		case ExprConditional:
			stack = append(stack, node.Left, node.Right, node.Third)
		case ExprCall, ExprArray:
			args, ok := nodeArgs(c, node)
			if !ok {
				return false
			}
			stack = append(stack, args...)
			if node.Kind != ExprCall || key(node.Symbol) != "GETBIT" || node.Provenance != BuiltinProvenance ||
				!validZeroDivisionCallNodeAt(c, id, node) || len(args) != 2 || args[1] == 0 || int(args[1]) >= len(c.Nodes) {
				continue
			}
			index := c.Nodes[args[1]]
			if index.Kind == ExprInteger && index.Provenance == LiteralProvenance &&
				index.Value.Constant() && (index.Value.Min < 0 || index.Value.Min > 63) {
				return true
			}
		}
	}
	return false
}

// HasLoadTimeKnownNonDivisionFailure recognizes proven literal construction failures.
func HasLoadTimeKnownNonDivisionFailure(c ExprCertificate) bool {
	if c.Profile == EngineEmuera1824 && HasLegacyGetbitParseFailure(c) {
		return true
	}
	root := c.Root
	if c.SourceRoot != 0 {
		root = c.SourceRoot
	}
	source := c
	source.Root = root
	if c.Source == "" || root == 0 || int(root) >= len(c.Nodes) || !verifySourceExpression(c.Source, source) {
		return false
	}
	for id, node := range c.Nodes {
		switch node.Kind {
		case ExprInvalid, ExprInteger, ExprString, ExprUnary, ExprBinary, ExprConditional:
		case ExprCall:
			if node.Provenance != BuiltinProvenance || !validZeroDivisionCallNodeAt(c, uint32(id), node) {
				return false
			}
			args, ok := nodeArgs(c, node)
			if !ok {
				return false
			}
			switch key(node.Symbol) {
			case "UNICODEBYTE":
				if len(args) != 1 {
					return false
				}
				if _, known := literalReductionString(c, args[0]); !known {
					return false
				}
			case "TOSTR":
				if len(args) != 2 {
					return false
				}
				if _, known := literalReductionInt(c, args[0]); !known {
					return false
				}
				format, known := literalReductionString(c, args[1])
				if !known || !literalReductionFormatSafe(format) && !literalFormatDefinitelyInvalid(format, c.Profile) {
					return false
				}
			case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE", "COLOR_FROMRGB":
				for _, arg := range args {
					if _, known := literalReductionInt(c, arg); !known {
						return false
					}
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	issue := literalReductionFirstIssue(c, root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true)
	return issue == otherReductionIssue || issue == overflowReductionIssue
}

func literalFormatDefinitelyInvalid(format string, profile EngineProfile) bool {
	if len(format) != 1 || format[0] < 'A' || format[0] > 'Z' && (format[0] < 'a' || format[0] > 'z') {
		return false
	}
	valid := "CDEFGNPXcdefgnpx"
	if profile != EngineEmuera1824 {
		valid += "BRbr"
	}
	return !strings.ContainsRune(valid, rune(format[0]))
}

func literalReductionFirstIssue(c ExprCertificate, id uint32, active []bool, prefix []uint8, restructure bool) literalReductionIssue {
	if id == 0 || int(id) >= len(c.Nodes) || active[id] {
		return noReductionIssue
	}
	active[id] = true
	defer func() { active[id] = false }()
	node := c.Nodes[id]
	visit := func(child uint32) literalReductionIssue {
		return literalReductionFirstIssue(c, child, active, prefix, restructure)
	}
	failure := func(bad bool) literalReductionIssue {
		if bad {
			return otherReductionIssue
		}
		return noReductionIssue
	}
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		return visit(node.Left)
	case ExprBinary:
		if !restructure && contracts.BinaryFor(node.Symbol).DivisorFirst {
			if issue := visit(node.Right); issue != noReductionIssue {
				return issue
			}
			right, valid := verifyRoot(c, node.Right)
			if !valid || !right.Known() {
				return noReductionIssue
			}
			if right.Constant() && right.Min == 0 {
				return zeroReductionIssue
			}
			if right.Min <= 0 && right.Max >= 0 {
				return noReductionIssue
			}
			if issue := visit(node.Left); issue != noReductionIssue {
				return issue
			}
		} else {
			if issue := visit(node.Left); issue != noReductionIssue {
				return issue
			}
			if !restructure && contracts.BinaryFor(node.Symbol).Lazy {
				value, known := literalReductionInt(c, node.Left)
				if !known || skippedBinaryRight(node.Symbol, Constant(value)) {
					return noReductionIssue
				}
			}
			if issue := visit(node.Right); issue != noReductionIssue {
				return issue
			}
		}
		if literalStringRepeatFails(c, node) {
			return otherReductionIssue
		}
		if contracts.BinaryFor(node.Symbol).DivisorFirst {
			left, leftKnown := literalReductionInt(c, node.Left)
			right, rightKnown := literalReductionInt(c, node.Right)
			if leftKnown && rightKnown && right == 0 {
				return zeroReductionIssue
			}
			if leftKnown && rightKnown && left == minInt() && right == -1 {
				return overflowReductionIssue
			}
			return noReductionIssue
		}
	case ExprConditional:
		if issue := visit(node.Left); issue != noReductionIssue {
			return issue
		}
		if !restructure {
			if value, known := literalReductionInt(c, node.Left); known {
				if value != 0 {
					return visit(node.Right)
				}
				return visit(node.Third)
			}
			left, right := visit(node.Right), visit(node.Third)
			if left == right {
				return left
			}
			return noReductionIssue
		}
		if issue := visit(node.Right); issue != noReductionIssue {
			return issue
		}
		return visit(node.Third)
	case ExprArray:
		args, ok := nodeArgs(c, node)
		if !ok {
			return noReductionIssue
		}
		for _, child := range args {
			if issue := visit(child); issue != noReductionIssue {
				return issue
			}
			if restructure {
				if issue := literalArraySelectorIssue(c, node, child); issue != noReductionIssue {
					return issue
				}
			}
		}
		if restructure && literalArrayReductionFails(c, node) {
			return otherReductionIssue
		}
		if restructure && !literalArrayReductionComplete(c, node) {
			return unknownReductionIssue
		}
	case ExprCall:
		if !validZeroDivisionCallNodeAt(c, id, node) {
			return noReductionIssue
		}
		args, ok := nodeArgs(c, node)
		if !ok {
			return noReductionIssue
		}
		children := args
		if restructure && node.Provenance != SummaryProvenance {
			children, ok = loadTimeReductionArguments(c, id, node, args)
			if !ok {
				return noReductionIssue
			}
		} else if !restructure {
			children = evaluatedCallArguments(c, node, args)
		}
		for index, child := range children {
			if child == 0 && xmlGetOmittedOutput(c, node, index) {
				continue
			}
			childRestructure := restructure
			if restructure && (key(node.Symbol) == "GETNUM" || key(node.Symbol) == "ERDNAME") && index > 0 {
				childRestructure = false
				if expressionHasMutableFactAfterStatefulCall(c) {
					return otherReductionIssue
				}
				result := validateZeroDivisionNode(c, child, make([]bool, len(c.Nodes)))
				if result.valid && result.fault {
					return zeroReductionIssue
				}
			}
			if issue := literalReductionFirstIssue(c, child, active, prefix, childRestructure); issue != noReductionIssue {
				return issue
			}
		}
		if node.Provenance != BuiltinProvenance {
			return noReductionIssue
		}
		switch key(node.Symbol) {
		case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE", "UNICODEBYTE", "STRFORM", "STRCOUNT", "TOSTR", "MONEYSTR", "CONVERT":
			return failure(!literalReductionPrefixSafe(c, id, prefix, restructure))
		}
		if restructure {
			return failure(!literalReductionPrefixSafe(c, id, prefix, true))
		}
	}
	return noReductionIssue
}

func literalReductionHasMutableArgument(c ExprCertificate, args []uint32) bool {
	_, readerOK := c.ArrayDeclarations.(variableShapeReader)
	_, contextOK := c.EvaluationSources.(EvaluationContextReader)
	if !readerOK || !contextOK {
		return false
	}
	stack := append([]uint32(nil), args...)
	seen := make([]bool, len(c.Nodes))
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if id == 0 || int(id) >= len(c.Nodes) || seen[id] {
			continue
		}
		seen[id] = true
		node := c.Nodes[id]
		if node.Kind == ExprArray && zeroDivisionKnownRANDSelector(c, node) {
			return true
		}
		if node.Kind == ExprCall && node.Provenance == BuiltinProvenance && (aggregateName(key(node.Symbol)) || HasResourceArgumentGuards(key(node.Symbol))) &&
			builtinSkipsReduction(c.Profile, key(node.Symbol)) && validZeroDivisionCallNodeAt(c, id, node) {
			return true
		}
		switch node.Kind {
		case ExprUnary, ExprSubstitution:
			stack = append(stack, node.Left)
		case ExprBinary:
			stack = append(stack, node.Left, node.Right)
		case ExprConditional:
			stack = append(stack, node.Left, node.Right, node.Third)
		}
		if node.Kind != ExprFact && node.Kind != ExprArray {
			continue
		}
		if shape, found := boundShape(c, node.Symbol); found && !shape.IsConstant() {
			return true
		}
	}
	return false
}

func literalReductionString(c ExprCertificate, id uint32) (string, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return "", false
	}
	node := c.Nodes[id]
	if node.Kind == ExprString && node.Provenance == LiteralProvenance {
		value, ok := verifyRoot(c, id)
		return value.Text, ok && value.Kind == StringValue
	}
	if node.Kind != ExprBinary || node.Symbol != "*" || !literalZeroExpression(c, id, make([]bool, len(c.Nodes))) {
		return "", false
	}
	str, count := node.Left, node.Right
	if kind, known := zeroDivisionActualKind(c, str); !known || kind != StringValue {
		str, count = count, str
	}
	value, ok := literalReductionString(c, str)
	repeat, known := literalReductionInt(c, count)
	if !ok || !known || repeat < 0 || repeat >= contracts.StringRepeatLimit || len(value) > contracts.FoldedStringLimit/(repeat+1) {
		return "", false
	}
	return strings.Repeat(value, repeat), true
}

func literalReductionRegexSafe(pattern string) bool {
	if len(pattern) > 4096 {
		return false
	}
	if len(pattern) >= 4 && (strings.HasPrefix(pattern, "(?=") || strings.HasPrefix(pattern, "(?!")) && strings.HasSuffix(pattern, ")") {
		return literalReductionRegexSafe(pattern[3 : len(pattern)-1])
	}
	if strings.Contains(pattern, "(?") {
		return false
	}
	inClass := false
	for index := 0; index < len(pattern); index++ {
		switch pattern[index] {
		case '{', '}':
			return false
		case '[':
			if inClass {
				return false
			}
			inClass = true
		case ']':
			inClass = false
		case '\\':
			index++
			if index >= len(pattern) {
				return false
			}
			escaped := pattern[index]
			if escaped == '_' || escaped >= utf8.RuneSelf {
				return false
			}
			if escaped >= '0' && escaped <= '9' || escaped >= 'A' && escaped <= 'Z' || escaped >= 'a' && escaped <= 'z' {
				if !strings.ContainsRune("adDsSwWbBfnrtvz", rune(escaped)) {
					return false
				}
			}
		}
	}
	_, err := syntax.Parse(pattern, syntax.Perl)
	return err == nil
}

func literalReductionFormatSafe(format string) bool {
	if format == "" {
		return true
	}
	if !strings.ContainsRune("CDEFGNPXcdefgnpx", rune(format[0])) || len(format) > 3 {
		return false
	}
	if len(format) == 1 {
		return true
	}
	precision, err := strconv.Atoi(format[1:])
	return err == nil && precision >= 0 && precision <= 99 && strings.Trim(format[1:], "0123456789") == ""
}

func literalStringRepeatFails(c ExprCertificate, node ExprNode) bool {
	if node.Symbol != "*" {
		return false
	}
	left, leftKnown := zeroDivisionActualKind(c, node.Left)
	right, rightKnown := zeroDivisionActualKind(c, node.Right)
	var count uint32
	if leftKnown && rightKnown && left == StringValue && right == IntegerValue {
		count = node.Right
	} else if leftKnown && rightKnown && left == IntegerValue && right == StringValue {
		count = node.Left
	} else {
		return false
	}
	if !literalZeroExpression(c, node.Left, make([]bool, len(c.Nodes))) || !literalZeroExpression(c, node.Right, make([]bool, len(c.Nodes))) {
		return false
	}
	value, known := literalReductionInt(c, count)
	return known && (value < 0 || value >= contracts.StringRepeatLimit)
}

func literalArrayReductionFails(c ExprCertificate, node ExprNode) bool {
	if c.ArrayDeclarations == nil {
		return false
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(node.Symbol)
	if !ok || !arrayDeclarationProofMatches(c, node.Symbol, declaration) || !literalArrayDeclarationShape(declaration) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != len(declaration.Dimensions) {
		return false
	}
	for i, arg := range args {
		if value, known := literalReductionInt(c, arg); known && (value < 0 || value >= declaration.Dimensions[i]) {
			return true
		}
		if value, known := literalReductionString(c, arg); known && value == "" {
			return true
		}
	}
	return false
}

func literalArrayReductionComplete(c ExprCertificate, node ExprNode) bool {
	if literalArrayReductionFails(c, node) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	for _, arg := range args {
		if literalArrayKeyMayReduce(c, arg, make([]bool, len(c.Nodes))) {
			return false
		}
	}
	return true
}

func literalArraySelectorIssue(c ExprCertificate, node ExprNode, arg uint32) literalReductionIssue {
	if !literalArrayKeyMayReduce(c, arg, make([]bool, len(c.Nodes))) {
		return noReductionIssue
	}
	if value, known := literalReductionString(c, arg); known && value == "" && c.ArrayDeclarations != nil {
		declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(node.Symbol)
		args, argsOK := nodeArgs(c, node)
		if ok && argsOK && c.NamePolicy.Equal(NameVariables, node.Symbol, declaration.Name) && arrayDeclarationProofMatches(c, node.Symbol, declaration) && literalArrayDeclarationShape(declaration) && len(args) == len(declaration.Dimensions) {
			return otherReductionIssue
		}
	}
	return unknownReductionIssue
}

func literalArrayKeyMayReduce(c ExprCertificate, id uint32, active []bool) bool {
	kind, known := zeroDivisionActualKind(c, id)
	if known && kind != StringValue {
		return false
	}
	return literalArrayKeyArgumentsReduce(c, id, active)
}

func literalArrayKeyArgumentsReduce(c ExprCertificate, id uint32, active []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || active[id] {
		return false
	}
	active[id] = true
	defer func() { active[id] = false }()
	node := c.Nodes[id]
	var children []uint32
	switch node.Kind {
	case ExprInteger, ExprString:
		return node.Provenance == LiteralProvenance
	case ExprFact, ExprArray:
		if shape, found := boundShape(c, node.Symbol); found && !shape.IsConstant() {
			return false
		}
		if node.Kind == ExprFact {
			return true
		}
		var ok bool
		children, ok = nodeArgs(c, node)
		if !ok {
			return true
		}
	case ExprUnary, ExprSubstitution:
		if node.Kind == ExprUnary && !validZeroDivisionUnaryOperator(node.Symbol) {
			return false
		}
		children = []uint32{node.Left}
	case ExprBinary:
		children = []uint32{node.Left, node.Right}
	case ExprConditional:
		children = []uint32{node.Left, node.Right, node.Third}
	case ExprCall:
		if node.Provenance == SummaryProvenance || node.Provenance == BuiltinProvenance && builtinSkipsReduction(c.Profile, key(node.Symbol)) {
			return false
		}
		if node.Provenance != BuiltinProvenance || !validZeroDivisionCallNodeAt(c, id, node) {
			return true
		}
		switch key(node.Symbol) {
		case "ARRAYMSORT", "CMATCH", "GDRAWG", "GDRAWSPRITE", "GETBGCOLOR", "GETCOLOR", "MATCH", "REPLACE":
			return false
		}
		var ok bool
		children, ok = nodeArgs(c, node)
		if !ok {
			return false
		}
	default:
		return true
	}
	for _, child := range children {
		if !literalArrayKeyArgumentsReduce(c, child, active) {
			return false
		}
	}
	return true
}
