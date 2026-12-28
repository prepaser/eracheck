package model

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

func ParseExpression(store *ExprStore, source string) (ExprID, bool) {
	return ParseExpressionWithPolicy(store, source, DefaultSyntaxPolicy())
}

func ParsePrintValueExpressionWithPolicy(store *ExprStore, source string, policy SyntaxPolicy) (ExprID, bool) {
	if store == nil {
		return 0, false
	}
	mark := store.Mark()
	parser := compactExpressionParser{store: store, tokens: NewPrintValueTokenCursorWithPolicy(source, policy), baseNodes: store.NodeCount(), allowOmitted: true}
	id, ok := parser.conditional()
	if !ok || !parser.tokens.Done() {
		store.Rollback(mark)
		return 0, false
	}
	return id, true
}

func ParseExpressionWithPolicy(store *ExprStore, source string, policy SyntaxPolicy) (ExprID, bool) {
	return parseExpressionWithPolicy(store, source, policy, false)
}

// ParseExecutionExpressionWithPolicy parses expressions with the runtime's
// omitted-argument representation. A final empty field is discarded; empty
// fields before another comma are retained as zero ExprIDs.
func ParseExecutionExpressionWithPolicy(store *ExprStore, source string, policy SyntaxPolicy) (ExprID, bool) {
	return parseExpressionWithPolicy(store, source, policy, true)
}

// ParseExecutionExpressionPositions records where each completed expression ends in source.
func ParseExecutionExpressionPositions(store *ExprStore, source string, policy SyntaxPolicy) (ExprID, map[ExprID]int, bool) {
	positions := make(map[ExprID]int)
	id, ok := parseExpressionWithPositions(store, source, policy, true, positions)
	return id, positions, ok
}

func parseExpressionWithPolicy(store *ExprStore, source string, policy SyntaxPolicy, allowOmitted bool) (ExprID, bool) {
	return parseExpressionWithPositions(store, source, policy, allowOmitted, nil)
}

func parseExpressionWithPositions(store *ExprStore, source string, policy SyntaxPolicy, allowOmitted bool, positions map[ExprID]int) (ExprID, bool) {
	if store == nil {
		return 0, false
	}
	mark := store.Mark()
	parser := compactExpressionParser{
		store:        store,
		tokens:       NewExpressionTokenCursorWithPolicy(source, policy),
		baseNodes:    store.NodeCount(),
		allowOmitted: allowOmitted,
		positions:    positions,
	}
	id, ok := parser.conditional()
	if !ok || !parser.tokens.Done() {
		store.Rollback(mark)
		return 0, false
	}
	return id, true
}

type compactExpressionParser struct {
	store                 *ExprStore
	tokens                ExpressionTokenCursor
	baseNodes             int
	nodeDepth             []uint16
	nesting               uint16
	allowOmitted          bool
	invalidNegatedPostfix bool
	invalidOperand        bool
	positions             map[ExprID]int
}

const (
	maxExpressionDepth     = 1024
	maxExpressionListCount = int(^uint16(0))
)

func (p *compactExpressionParser) addNode(node ExprNode, children ...ExprID) (ExprID, bool) {
	depth := uint16(1)
	for _, child := range children {
		if child == 0 {
			continue
		}
		childDepth := uint16(1)
		childIndex := int(child) - p.baseNodes
		if childIndex >= 0 && childIndex < len(p.nodeDepth) && p.nodeDepth[childIndex] != 0 {
			childDepth = p.nodeDepth[childIndex]
		}
		if childDepth >= depth {
			depth = childDepth + 1
		}
	}
	if depth > maxExpressionDepth {
		return 0, false
	}
	id := p.store.Add(node)
	if p.positions != nil {
		p.positions[id] = p.tokens.pos
	}
	nodeIndex := int(id) - p.baseNodes
	if nodeIndex != len(p.nodeDepth) {
		return 0, false
	}
	p.nodeDepth = append(p.nodeDepth, depth)
	return id, true
}

func (p *compactExpressionParser) conditional() (ExprID, bool) {
	condition, ok := p.logical()
	for p.tokens.Take("?") {
		whenTrue, trueOK := p.logical()
		if !p.tokens.Take("#") {
			return 0, false
		}
		whenFalse, falseOK := p.logical()
		var conditionOK bool
		condition, conditionOK = p.addNode(ExprNode{Kind: ExprConditional, Left: condition, Right: whenTrue, Third: whenFalse}, condition, whenTrue, whenFalse)
		if !conditionOK {
			return 0, false
		}
		ok = ok && trueOK && falseOK
	}
	return condition, ok
}

func (p *compactExpressionParser) logical() (ExprID, bool) {
	return p.binary(p.bitwise, runtimelex.Logical)
}
func (p *compactExpressionParser) bitwise() (ExprID, bool) {
	return p.binary(p.equality, runtimelex.Bitwise)
}
func (p *compactExpressionParser) equality() (ExprID, bool) {
	return p.binary(p.relational, runtimelex.Equality)
}
func (p *compactExpressionParser) relational() (ExprID, bool) {
	return p.binary(p.shift, runtimelex.Relational)
}
func (p *compactExpressionParser) shift() (ExprID, bool) {
	return p.binary(p.add, runtimelex.Shift)
}
func (p *compactExpressionParser) add() (ExprID, bool) {
	return p.binary(p.multiply, runtimelex.Additive)
}
func (p *compactExpressionParser) multiply() (ExprID, bool) {
	return p.binary(p.unary, runtimelex.Multiplicative)
}

func (p *compactExpressionParser) unary() (ExprID, bool) { return p.unaryMode(true, true) }

func (p *compactExpressionParser) unaryMode(allowArray, allowPostfix bool) (ExprID, bool) {
	if p.nesting >= maxExpressionDepth {
		return 0, false
	}
	p.nesting++
	defer func() { p.nesting-- }()

	for _, op := range []string{"++", "--", "!", "-", "+", "~"} {
		if p.tokens.Take(op) {
			if next, _ := p.tokens.Peek(); next == "++" || next == "--" || next == "!" || next == "-" || next == "+" || next == "~" {
				return 0, false
			}
			child, ok := p.unaryMode(allowArray, allowPostfix && op != "!")
			if op == "++" || op == "--" {
				if !p.incrementTarget(child) {
					return 0, false
				}
			}
			id, addOK := p.addNode(ExprNode{Kind: ExprUnary, Data: uint64(p.store.Intern(op)), Left: child}, child)
			return id, ok && addOK
		}
	}
	if p.tokens.Take("(") {
		id, ok := p.conditional()
		if !p.tokens.Take(")") {
			if next, exists := p.tokens.Peek(); ok && exists && next == "," {
				p.invalidOperand = true
			}
			return 0, false
		}
		if ok && id != 0 && p.store.nodes[id].Kind == ExprName {
			p.store.nodes[id].Flags |= exprGrouped
		}
		return p.postfix(id, ok, allowPostfix)
	}
	token, present := p.tokens.Pop()
	if !present || token == ")" || token == "," || token == "#" || token == "?" {
		p.invalidOperand = true
		return 0, false
	}
	if token == "\x00" || invalidExpressionNameToken(token) {
		return 0, false
	}
	if IsNativeInvalidNumericLiteral(token) {
		return 0, false
	}
	if id, ok := p.literal(token); ok {
		return p.postfix(id, true, allowPostfix)
	}
	if decimalIntegerToken(token) {
		return 0, false
	}
	if !p.tokens.Take("(") {
		id, ok := p.name(token, allowArray)
		return p.postfix(id, ok, allowPostfix)
	}
	if strings.ContainsRune(token, '@') {
		return 0, false
	}
	return p.call(token)
}

func invalidExpressionNameToken(token string) bool {
	switch token {
	case ")", "]", "}", ",", ":", "=", "*", "/", "%", "&", "|", "^", "<", ">", "<=", ">=", "==", "!=", "&&", "||", "^^", "!&", "!|", "<<", ">>", "?", "#":
		return true
	default:
		return false
	}
}

func decimalIntegerToken(token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}

func (p *compactExpressionParser) postfix(id ExprID, ok, allowed bool) (ExprID, bool) {
	if token, exists := p.tokens.Peek(); exists && (token == "++" || token == "--") {
		if !p.incrementTarget(id) {
			return id, ok
		}
		if !allowed {
			p.invalidNegatedPostfix = true
			return id, false
		}
		p.tokens.Pop()
		postfix := token + "post"
		var addOK bool
		id, addOK = p.addNode(ExprNode{Kind: ExprUnary, Data: uint64(p.store.Intern(postfix)), Left: id}, id)
		ok = ok && addOK
	}
	return id, ok
}

func (p *compactExpressionParser) incrementTarget(id ExprID) bool {
	if id == 0 {
		return false
	}
	node, ok := p.store.Node(id)
	return ok && (node.Kind == ExprName || node.Kind == ExprArray)
}

func (p *compactExpressionParser) literal(token string) (ExprID, bool) {
	if p.tokens.printValue && strings.HasPrefix(token, "'") {
		value := DecodeStringLiteral(token[1:])
		return p.addNode(ExprNode{Kind: ExprString, Data: uint64(p.store.Intern(value))})
	}
	if value, ok := ParseIntLiteral(token); ok {
		return p.addNode(ExprNode{Kind: ExprInteger, Data: uint64(int64(value))})
	}
	if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
		value := DecodeStringLiteral(token[1 : len(token)-1])
		return p.addNode(ExprNode{Kind: ExprString, Data: uint64(p.store.Intern(value))})
	}
	if source, ok := formattedTokenBody(token); ok {
		value := DecodeStringLiteral(source)
		data := uint64(p.store.Intern(value)) | exprFormattedMask
		raw := p.store.Intern(source)
		if uint64(raw) > exprFormattedSourceMask {
			return 0, false
		}
		data |= uint64(raw) << 32
		if FormattedStringHasInterpolation(token) {
			data |= exprFormattedDynamicMask
		}
		return p.addNode(ExprNode{Kind: ExprString, Data: data})
	}
	return 0, false
}

func formattedTokenBody(token string) (string, bool) {
	if len(token) >= 3 && strings.HasPrefix(token, `@"`) && token[len(token)-1] == '"' {
		return token[2 : len(token)-1], true
	}
	if len(token) > 4 && strings.HasPrefix(token, `\@`) && strings.HasSuffix(token, `\@`) {
		return token, true
	}
	return "", false
}

func FormattedStringHasInterpolation(token string) bool {
	if strings.HasPrefix(token, `\@`) {
		return true
	}
	for i := 2; i < len(token)-1; i++ {
		switch token[i] {
		case '%', '{':
			return true
		case '\\':
			if i+1 < len(token)-1 {
				if token[i+1] == '@' {
					return true
				}
				i++
			}
		case '*', '+', '=', '/', '$':
			if i+2 < len(token)-1 && token[i] == token[i+1] && token[i] == token[i+2] {
				return true
			}
		}
	}
	return false
}

func (p *compactExpressionParser) name(token string, allowArray bool) (ExprID, bool) {
	if !allowArray || !p.tokens.Take(":") {
		return p.addNode(ExprNode{Kind: ExprName, Data: uint64(p.store.Intern(token))})
	}
	var indices []ExprID
	for {
		index, ok := p.unaryMode(false, true)
		if !ok {
			return 0, false
		}
		indices = append(indices, index)
		if len(indices) > maxExpressionListCount {
			return 0, false
		}
		if !p.tokens.Take(":") {
			return p.addList(ExprArray, token, indices)
		}
	}
}

func (p *compactExpressionParser) call(token string) (ExprID, bool) {
	var args []ExprID
	if p.tokens.Take(")") {
		return p.addList(ExprCall, token, nil)
	}
	for {
		if p.allowOmitted {
			next, exists := p.tokens.Peek()
			if exists && next == ")" {
				p.tokens.Pop()
				return p.addList(ExprCall, token, args)
			}
			if exists && next == "," {
				p.tokens.Pop()
				args = append(args, 0)
				continue
			}
		}
		arg, ok := p.conditional()
		if !ok {
			return 0, false
		}
		args = append(args, arg)
		if len(args) > maxExpressionListCount {
			return 0, false
		}
		if p.tokens.Take(")") {
			return p.addList(ExprCall, token, args)
		}
		if !p.tokens.Take(",") {
			return 0, false
		}
	}
}

func (p *compactExpressionParser) addList(kind ExprKind, name string, values []ExprID) (ExprID, bool) {
	if len(values) > maxExpressionListCount {
		return 0, false
	}
	start, count := p.store.AddArgs(values)
	return p.addNode(ExprNode{Kind: kind, Data: uint64(p.store.Intern(name)), Left: ExprID(start), Count: uint16(count)}, values...)
}

func (p *compactExpressionParser) binary(next func() (ExprID, bool), precedence runtimelex.Precedence) (ExprID, bool) {
	left, ok := next()
	for {
		op, exists := p.tokens.Peek()
		if !exists || runtimelex.BinaryPrecedence(op) != precedence {
			break
		}
		p.tokens.Pop()
		right, rightOK := next()
		var nodeOK bool
		left, nodeOK = p.addNode(ExprNode{
			Kind: ExprBinary, Data: uint64(p.store.Intern(op)), Left: left, Right: right,
		}, left, right)
		if !nodeOK {
			return 0, false
		}
		ok = ok && rightOK
	}
	return left, ok
}

func DecodeStringLiteral(source string) string {
	var out strings.Builder
	for i := 0; i < len(source); i++ {
		if source[i] != '\\' || i+1 == len(source) {
			out.WriteByte(source[i])
			continue
		}
		i++
		switch source[i] {
		case '\n':
		case 's':
			out.WriteByte(' ')
		case 'S':
			out.WriteString("　")
		case 't':
			out.WriteByte('\t')
		case 'n':
			out.WriteByte('\n')
		default:
			out.WriteByte(source[i])
		}
	}
	return out.String()
}

func ParseIntLiteral(token string) (int, bool) {
	if token == "" || token[0] < '0' || token[0] > '9' || strings.ContainsRune(token, '_') {
		return 0, false
	}
	if value, ok := parseExponentIntLiteral(token); ok {
		return value, true
	}
	base, start := exponentLiteralBase(token)
	value, ok := parseNativeInteger(token[start:], base)
	if !ok || int64(int(value)) != value {
		return 0, false
	}
	return int(value), true
}

func ValidNativeIntegerLiteral(token string) bool {
	if _, ok := ParseIntLiteral(token); ok {
		return true
	}
	if token == "" || token[0] < '0' || token[0] > '9' || strings.ContainsRune(token, '_') {
		return false
	}
	base, start := exponentLiteralBase(token)
	marker := exponentMarker(token, start, base)
	if marker <= start || marker >= len(token)-1 {
		return false
	}
	significand, exponent, ok := exponentParts(token, marker, base)
	if !ok || int32(exponent) == 0 {
		return false
	}
	exponentBase := 10.0
	if token[marker] == 'p' || token[marker] == 'P' {
		exponentBase = 2
	}
	return float64(significand)*math.Pow(exponentBase, float64(int32(exponent))) == float64(math.MaxInt64)
}

// IsNativeInvalidNumericLiteral identifies nondecimal exponent syntax rejected by native parsing.
func IsNativeInvalidNumericLiteral(token string) bool {
	if token == "" || token[0] < '0' || token[0] > '9' || strings.ContainsRune(token, '_') {
		return false
	}
	base, start := exponentLiteralBase(token)
	if base == 10 {
		return false
	}
	marker := exponentMarker(token, start, base)
	return marker > start && marker+1 < len(token) && token[marker+1] == '-'
}

// ExpressionContainsNativeInvalidNumericLiteral scans one expression without accepting quoted text.
func ExpressionContainsNativeInvalidNumericLiteral(source string) bool {
	source, _, _ = NormalizeSourceMarkers(source, DefaultSyntaxPolicy())
	return expressionContainsNativeInvalidNumericLiteral(source)
}

// ExpressionHasUnexpectedTrailingSource identifies another term after a complete expression.
func ExpressionHasUnexpectedTrailingSource(source string) bool {
	return ExpressionHasUnexpectedTrailingSourceWithPolicy(source, DefaultSyntaxPolicy())
}

func ExpressionHasUnexpectedTrailingSourceWithPolicy(source string, policy SyntaxPolicy) bool {
	source, _, _ = NormalizeSourceMarkers(source, policy)
	store := NewExprStore()
	parser := compactExpressionParser{store: &store, tokens: NewExpressionTokenCursorWithPolicy(source, policy), baseNodes: store.NodeCount()}
	if _, ok := parser.conditional(); !ok || parser.tokens.Done() {
		return false
	}
	return expressionStartsAdjacentTerm(parser.tokens.source[parser.tokens.pos:], policy)
}

func expressionStartsAdjacentTerm(source string, policy SyntaxPolicy) bool {
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	token, ok := cursor.Pop()
	if !ok || token == "\x00" {
		return false
	}
	switch token {
	case ")", "]", ",", ":", "?", "#", "+", "-", "*", "/", "%", "!", "<", ">", "<=", ">=", "==", "!=", "&&", "||", "!&", "!|", "&", "|", "^", "<<", ">>":
		return false
	default:
		return true
	}
}

func expressionContainsNativeInvalidNumericLiteral(source string) bool {
	for i := 0; i < len(source); {
		r, size := utf8.DecodeRuneInString(source[i:])
		if IsSyntaxSpace(r) {
			i += size
			continue
		}
		if source[i] == '"' {
			end, closed := expressionStringEnd(source, i+1)
			if !closed {
				return false
			}
			i = end
			continue
		}
		if i+1 < len(source) && source[i:i+2] == `\@` {
			end := formattedConditionalEndWithPolicy(source, i, DefaultSyntaxPolicy())
			if end < 0 {
				return false
			}
			if formattedBodyContainsNativeInvalidNumericLiteral(source[i : end+1]) {
				return true
			}
			i = end + 1
			continue
		}
		if i+1 < len(source) && source[i:i+2] == `@"` {
			end := formattedStringEnd(source, i)
			if end < 0 {
				return false
			}
			if formattedExpressionContainsNativeInvalidNumericLiteral(source[i : end+1]) {
				return true
			}
			i = end + 1
			continue
		}
		if r == ';' {
			return false
		}
		if source[i] >= '0' && source[i] <= '9' {
			end := nativeNumericWordEnd(source, i)
			if IsNativeInvalidNumericLiteral(source[i:end]) {
				return true
			}
			i = end
			continue
		}
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if !strings.ContainsRune(expressionPunctuation, r) {
			i = expressionWordEnd(source, i, DefaultSyntaxPolicy())
			continue
		}
		i += size
	}
	return false
}

func nativeNumericWordEnd(source string, start int) int {
	at := start
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		prefix := source[start:at]
		if (r == '+' || r == '-') && numericSignPrefix(prefix, true) {
			at += size
			continue
		}
		if IsSyntaxSpace(r) || strings.ContainsRune(expressionPunctuation, r) {
			break
		}
		at += size
	}
	return at
}

func formattedExpressionContainsNativeInvalidNumericLiteral(source string) bool {
	if len(source) < 3 || source[0:2] != `@"` || source[len(source)-1] != '"' {
		return false
	}
	return formattedBodyContainsNativeInvalidNumericLiteral(source[2 : len(source)-1])
}

func formattedBodyContainsNativeInvalidNumericLiteral(body string) bool {
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			end := formattedEscapeEnd(body, i)
			if end < 0 {
				return false
			}
			contentEnd := end
			if end > i && end < len(body) && body[end] == '@' && body[end-1] == '\\' {
				contentEnd--
			}
			if i+1 < len(body) && body[i+1] == '@' && formattedConditionalContainsNativeInvalidNumericLiteral(body[i+2:contentEnd]) {
				return true
			}
			i = end
		case '{':
			end := formattedBraceEnd(body, i)
			if end < 0 {
				return false
			}
			if ExpressionContainsNativeInvalidNumericLiteral(body[i+1 : end]) {
				return true
			}
			i = end
		case '%':
			end := formattedInterpolationEnd(body, i)
			if end < 0 {
				return false
			}
			if ExpressionContainsNativeInvalidNumericLiteral(body[i+1 : end]) {
				return true
			}
			i = end
		}
	}
	return false
}

func formattedConditionalContainsNativeInvalidNumericLiteral(body string) bool {
	question := formattedConditionalDelimiter(body, '?')
	if question < 0 {
		return false
	}
	if ExpressionContainsNativeInvalidNumericLiteral(body[:question]) {
		return true
	}
	return formattedBodyContainsNativeInvalidNumericLiteral(body[question+1:])
}

func formattedConditionalDelimiter(source string, delimiter byte) int {
	depth := 0
	quoted, escaped := false, false
	for i := 0; i < len(source); i++ {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case source[i] == '\\':
				escaped = true
			case source[i] == '"':
				quoted = false
			}
			continue
		}
		if source[i] == '"' {
			quoted = true
			continue
		}
		switch source[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if source[i] == delimiter && depth == 0 {
				return i
			}
		}
	}
	return -1
}

func parseExponentIntLiteral(token string) (int, bool) {
	base, start := exponentLiteralBase(token)
	marker := exponentMarker(token, start, base)
	if marker <= 0 || marker >= len(token)-1 {
		return 0, false
	}
	significand, exponent, ok := exponentParts(token, marker, base)
	if !ok {
		return 0, false
	}
	result, ok := nativeExponentValue(significand, exponent, token[marker])
	if !ok || int64(int(result)) != result {
		return 0, false
	}
	return int(result), true
}

func exponentParts(token string, marker, base int) (int64, int64, bool) {
	significandToken := token[:marker]
	if base != 10 {
		significandToken = significandToken[2:]
	}
	significand, ok := parseNativeInteger(significandToken, base)
	if !ok {
		return 0, 0, false
	}
	exponent, ok := parseNativeExponentInteger(token[marker+1:], base)
	return significand, exponent, ok
}

func exponentLiteralBase(token string) (int, int) {
	if len(token) < 2 || token[0] != '0' {
		return 10, 0
	}
	switch token[1] {
	case 'x', 'X':
		return 16, 2
	case 'b', 'B':
		return 2, 2
	default:
		return 10, 0
	}
}

func exponentMarker(token string, start, base int) int {
	for i := start; i < len(token); i++ {
		c := token[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == 'p' || c == 'e' && base != 16 {
			return i
		}
	}
	return -1
}

func parseNativeInteger(token string, base int) (int64, bool) {
	if base == 10 {
		value, err := strconv.ParseInt(token, base, 64)
		return value, err == nil
	}
	if token == "" {
		return 0, false
	}
	negative := token[0] == '-'
	if negative {
		return 0, false
	}
	if token[0] == '+' {
		digits := token[1:]
		value, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return 0, false
		}
		return int64(value), true
	}
	value, err := strconv.ParseUint(token, base, 64)
	return int64(value), err == nil
}

func parseNativeExponentInteger(token string, base int) (int64, bool) {
	return parseNativeInteger(token, base)
}

func nativeExponentValue(significand, exponent int64, marker byte) (int64, bool) {
	exponent = int64(int32(exponent))
	if exponent == 0 {
		return significand, true
	}
	exponentBase := 10.0
	if marker == 'p' || marker == 'P' {
		exponentBase = 2
	}
	result := float64(significand) * math.Pow(exponentBase, float64(int32(exponent)))
	if math.IsNaN(result) || math.IsInf(result, 0) || result >= float64(math.MaxInt64) || result < float64(math.MinInt64) {
		return 0, false
	}
	return int64(result), true
}
