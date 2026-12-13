package model

import (
	"strings"
	"unicode/utf8"
)

type WhitespaceFieldCursor struct {
	source string
	at     int
	policy SyntaxPolicy
}

func NewWhitespaceFieldCursor(source string) WhitespaceFieldCursor {
	return NewWhitespaceFieldCursorWithPolicy(source, DefaultSyntaxPolicy())
}

func NewWhitespaceFieldCursorWithPolicy(source string, policy SyntaxPolicy) WhitespaceFieldCursor {
	return WhitespaceFieldCursor{source: source, policy: policy}
}

func (c *WhitespaceFieldCursor) Next() (string, int, int, bool) {
	for c.at < len(c.source) {
		r, size := utf8.DecodeRuneInString(c.source[c.at:])
		if !isSyntaxSpace(r, c.policy) {
			break
		}
		c.at += size
	}
	if c.at >= len(c.source) {
		return "", 0, 0, false
	}
	start := c.at
	for c.at < len(c.source) {
		r, size := utf8.DecodeRuneInString(c.source[c.at:])
		if isSyntaxSpace(r, c.policy) {
			break
		}
		c.at += size
	}
	return c.source[start:c.at], start, c.at, true
}

func WhitespaceFieldCount(source string) int {
	return WhitespaceFieldCountWithPolicy(source, DefaultSyntaxPolicy())
}

func WhitespaceFieldCountWithPolicy(source string, policy SyntaxPolicy) int {
	cursor := NewWhitespaceFieldCursorWithPolicy(source, policy)
	count := 0
	for {
		if _, _, _, ok := cursor.Next(); !ok {
			return count
		}
		count++
	}
}

func FirstWhitespaceFieldEqualFold(source, want string) bool {
	return FirstWhitespaceFieldEqualFoldWithPolicy(source, want, DefaultSyntaxPolicy())
}

func FirstWhitespaceFieldEqualFoldWithPolicy(source, want string, policy SyntaxPolicy) bool {
	cursor := NewWhitespaceFieldCursorWithPolicy(source, policy)
	field, _, _, ok := cursor.Next()
	return ok && strings.EqualFold(field, want)
}

func CompactWhitespaceFields(source string) string {
	return CompactWhitespaceFieldsWithPolicy(source, DefaultSyntaxPolicy())
}

func CompactWhitespaceFieldsWithPolicy(source string, policy SyntaxPolicy) string {
	cursor := NewWhitespaceFieldCursorWithPolicy(source, policy)
	var out strings.Builder
	for {
		field, _, _, ok := cursor.Next()
		if !ok {
			return out.String()
		}
		out.WriteString(field)
	}
}

type SyntaxToken struct {
	Kind        TokenKind
	Text        string
	Byte, Width int
}

// SyntaxPolicy contains the runtime switches that alter source tokenization.
// The defaults match Emuera's normal configuration.
type SyntaxPolicy struct {
	AllowFullWidthSpace            bool
	PreserveSimpleStringSemicolons bool
	CaseSensitive                  bool
	CommandCaseSensitive           bool
	Markers                        SourceMarkerMode
	Debug                          bool
}

// SourceMarkerMode controls the source markers recognized by the runtime
// reader. Common mode keeps the modern-only marker ambiguous.
type SourceMarkerMode uint8

const (
	SourceMarkersNone SourceMarkerMode = iota
	SourceMarkersLegacy
	SourceMarkersModern
	SourceMarkersCommon
)

func DefaultSyntaxPolicy() SyntaxPolicy {
	return SyntaxPolicy{AllowFullWidthSpace: true, Markers: SourceMarkersModern}
}

// NormalizeSourceMarkers replaces active marker bytes with spaces so byte
// spans remain aligned with the original source. It stops at an ordinary
// comment marker and never changes quoted text.
func NormalizeSourceMarkers(source string, policy SyntaxPolicy) (string, bool, bool) {
	if source == "" || policy.Markers == SourceMarkersNone || strings.IndexByte(source, ';') < 0 {
		return source, false, false
	}
	var out strings.Builder
	out.Grow(len(source))
	quoted, escaped, changed, ambiguous, atStart := false, false, false, false, true
	for i := 0; i < len(source); {
		if quoted {
			out.WriteByte(source[i])
			if escaped {
				escaped = false
			} else if source[i] == '\\' {
				escaped = true
			} else if source[i] == '"' {
				quoted = false
			}
			i++
			continue
		}
		if source[i] == '"' {
			quoted = true
			out.WriteByte(source[i])
			i++
			continue
		}
		if source[i] == ';' && i+3 <= len(source) {
			marker := source[i : i+3]
			if marker == ";!;" || marker == ";#;" || marker == ";^;" {
				active := sourceMarkerActive(marker, policy, atStart)
				if marker == ";^;" && policy.Markers == SourceMarkersCommon && atStart {
					ambiguous = true
				}
				if active {
					out.WriteString("   ")
					changed = true
					i += 3
					continue
				}
				break
			}
			break
		}
		r, size := utf8.DecodeRuneInString(source[i:])
		out.WriteString(source[i : i+size])
		if !isSyntaxSpace(r, policy) {
			atStart = false
		}
		i += size
	}
	if !changed {
		return source, ambiguous, false
	}
	if out.Len() < len(source) {
		out.WriteString(source[out.Len():])
	}
	return out.String(), ambiguous, true
}

// NormalizeLeadingSourceMarkers applies only the ReadEnabledLine prefix
// behavior. Inline markers remain in the source for raw-text consumers and
// are interpreted later by expression lexers.
func NormalizeLeadingSourceMarkers(source string, policy SyntaxPolicy) (string, bool, bool) {
	if source == "" || policy.Markers == SourceMarkersNone {
		return source, false, false
	}
	at := 0
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if !isSyntaxSpace(r, policy) {
			break
		}
		at += size
	}
	start := at
	ambiguous := false
	for at+3 <= len(source) && source[at] == ';' {
		marker := source[at : at+3]
		if marker != ";!;" && marker != ";#;" && marker != ";^;" {
			break
		}
		if marker == ";^;" && policy.Markers == SourceMarkersCommon {
			ambiguous = true
		}
		if !sourceMarkerActive(marker, policy, true) {
			break
		}
		at += 3
		for at < len(source) {
			r, size := utf8.DecodeRuneInString(source[at:])
			if !isSyntaxSpace(r, policy) {
				break
			}
			at += size
		}
	}
	if at == start {
		return source, ambiguous, false
	}
	var out strings.Builder
	out.Grow(len(source))
	out.WriteString(source[:start])
	for i := start; i < at; {
		r, size := utf8.DecodeRuneInString(source[i:])
		if r == ';' && i+3 <= at {
			out.WriteString("   ")
			i += 3
			continue
		}
		out.WriteString(source[i : i+size])
		i += size
	}
	out.WriteString(source[at:])
	return out.String(), ambiguous, true
}

func sourceMarkerActive(marker string, policy SyntaxPolicy, atStart bool) bool {
	switch marker {
	case ";!;":
		return true
	case ";#;":
		return policy.Debug
	case ";^;":
		return policy.Markers == SourceMarkersModern && atStart
	default:
		return false
	}
}

func SourceHasAmbiguousMarkers(source string, policy SyntaxPolicy) bool {
	if policy.Markers != SourceMarkersCommon || !strings.Contains(source, ";^;") {
		return false
	}
	for _, line := range SourceLines(source) {
		if _, ambiguous, _ := NormalizeLeadingSourceMarkers(line, policy); ambiguous {
			return true
		}
	}
	return false
}

func TrimSyntaxSpace(source string, policy SyntaxPolicy) string {
	start := 0
	for start < len(source) {
		r, size := utf8.DecodeRuneInString(source[start:])
		if !isSyntaxSpace(r, policy) {
			break
		}
		start += size
	}
	end := len(source)
	for end > start {
		r, size := utf8.DecodeLastRuneInString(source[start:end])
		if !isSyntaxSpace(r, policy) {
			break
		}
		end -= size
	}
	return source[start:end]
}

type SyntaxCursor struct {
	source string
	at     int
	policy SyntaxPolicy
}

func NewSyntaxCursor(source string) SyntaxCursor {
	return NewSyntaxCursorWithPolicy(source, DefaultSyntaxPolicy())
}

func NewSyntaxCursorWithPolicy(source string, policy SyntaxPolicy) SyntaxCursor {
	return SyntaxCursor{source: source, policy: policy}
}

func (c *SyntaxCursor) Next() (SyntaxToken, bool) {
	token, next, ok := NextSyntaxTokenWithPolicy(c.source, c.at, c.policy)
	c.at = next
	return token, ok
}

func NextSyntaxToken(source string, i int) (SyntaxToken, int, bool) {
	return NextSyntaxTokenWithPolicy(source, i, DefaultSyntaxPolicy())
}

func NextSyntaxTokenWithPolicy(source string, i int, policy SyntaxPolicy) (SyntaxToken, int, bool) {
	for {
		i = skipSyntaxSpaceWithPolicy(source, i, policy)
		if i >= len(source) {
			return SyntaxToken{}, i, false
		}
		if !policy.PreserveSimpleStringSemicolons && i+3 <= len(source) && source[i] == ';' {
			marker := source[i : i+3]
			if marker == ";!;" || marker == ";#;" || marker == ";^;" {
				if sourceMarkerActive(marker, policy, false) {
					i += 3
					continue
				}
			}
		}
		break
	}
	r, size := utf8.DecodeRuneInString(source[i:])
	if r == ';' && !policy.PreserveSimpleStringSemicolons {
		return SyntaxToken{}, i, false
	}
	if r == '"' {
		return syntaxStringToken(source, i, size, policy)
	}
	if IsSyntaxPunct(r) {
		return SyntaxToken{TokenPunct, source[i : i+size], i, size}, i + size, true
	}
	return syntaxWordTokenWithPolicy(source, i, policy)
}

func skipSyntaxSpaceWithPolicy(source string, i int, policy SyntaxPolicy) int {
	for i < len(source) {
		r, size := utf8.DecodeRuneInString(source[i:])
		if !isSyntaxSpace(r, policy) {
			break
		}
		i += size
	}
	return i
}

func syntaxStringToken(source string, start, size int, policy SyntaxPolicy) (SyntaxToken, int, bool) {
	if start > 0 && source[start-1] == '@' {
		end := formattedStringEndWithPolicy(source, start-1, policy)
		if end < 0 {
			end = len(source) - 1
		}
		return SyntaxToken{TokenString, source[start : end+1], start, end + 1 - start}, end + 1, true
	}
	i, escaped := start+size, false
	for i < len(source) {
		r, next := utf8.DecodeRuneInString(source[i:])
		i += next
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
		} else if r == '"' {
			break
		}
	}
	return SyntaxToken{TokenString, source[start:i], start, i - start}, i, true
}

func formattedStringEnd(source string, start int) int {
	return formattedStringEndWithPolicy(source, start, DefaultSyntaxPolicy())
}

func formattedStringEndWithPolicy(source string, start int, policy SyntaxPolicy) int {
	return formattedStringEndDepth(source, start, policy, 0)
}

func formattedStringEndDepth(source string, start int, policy SyntaxPolicy, depth int) int {
	if depth >= 64 {
		return -1
	}
	if start < 0 || start+1 >= len(source) || source[start:start+2] != `@"` {
		return -1
	}
	for i := start + 2; i < len(source); i++ {
		switch source[i] {
		case '\\':
			end := formattedEscapeEndWithPolicy(source, i, policy)
			if end < 0 {
				return -1
			}
			i = end
		case '%':
			end := formattedInterpolationEndDepth(source, i, policy, depth)
			if end < 0 {
				return -1
			}
			i = end
		case '{':
			end := formattedBraceEnd(source, i)
			if end < 0 {
				return -1
			}
			i = end
		case '"':
			return i
		}
	}
	return -1
}

func formattedEscapeEnd(source string, at int) int {
	return formattedEscapeEndWithPolicy(source, at, DefaultSyntaxPolicy())
}

func formattedEscapeEndWithPolicy(source string, at int, policy SyntaxPolicy) int {
	if at+1 < len(source) && source[at+1] == '@' {
		if end := formattedConditionalEndWithPolicy(source, at, policy); end >= 0 {
			return end
		}
		return formattedShortRegionEnd(source, at, 0, policy)
	}
	return at + 1
}

func formattedConditionalEndWithPolicy(source string, start int, policy SyntaxPolicy) int {
	markers := formattedMarkerCursor{source: source, next: start + 2}
	marker, next := markers.Next(), markers.Next()
	depth := 1
	for marker >= 0 {
		if formattedConditionalStart(source, marker, next, policy) {
			depth++
		} else {
			depth--
		}
		if depth != 0 {
			marker, next = next, markers.Next()
			continue
		}
		body := source[start+2 : marker]
		question := formattedConditionalDelimiter(body, '?')
		if question < 0 {
			return -1
		}
		condition := TrimSyntaxSpace(body[:question], policy)
		if condition == "" {
			return -1
		}
		store := NewExprStore()
		if _, ok := ParseExecutionExpressionWithPolicy(&store, condition, policy); !ok {
			return -1
		}
		return marker + 1
	}
	return -1
}

func formattedShortRegionEnd(source string, start, depth int, policy SyntaxPolicy) int {
	if depth >= 64 {
		return -1
	}
	nesting, question := 0, false
	quoted, escaped := false, false
	for i := start + 2; i < len(source); i++ {
		if !quoted && i+1 < len(source) && source[i:i+2] == `\@` {
			end := formattedConditionalEndWithPolicy(source, i, policy)
			if end < 0 {
				return -1
			}
			i = end
			continue
		}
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
			nesting++
		case ')', ']', '}':
			if nesting > 0 {
				nesting--
			}
		case '?':
			if !question && nesting == 0 {
				condition := TrimSyntaxSpace(source[start+2:i], policy)
				if condition == "" {
					return -1
				}
				store := NewExprStore()
				if _, ok := ParseExecutionExpressionWithPolicy(&store, condition, policy); !ok {
					return -1
				}
				question = true
			}
		case '#':
			if question && nesting == 0 {
				return -1
			}
		}
	}
	return -1
}

type formattedMarkerCursor struct {
	source string
	next   int
}

func (c *formattedMarkerCursor) Next() int {
	marker := NextFormattedMarker(c.source, c.next)
	if marker < 0 {
		c.next = len(c.source)
	} else {
		c.next = marker + 2
	}
	return marker
}

// NextFormattedMarker applies the condition and FORM text escape rules.
func NextFormattedMarker(source string, start int) int {
	quoted, escaped, branch := false, false, false
	depth := 0
	for i := start; i+1 < len(source); i++ {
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
		if !branch && source[i] == '"' {
			quoted = true
			continue
		}
		if source[i] == '\\' {
			if source[i+1] == '@' {
				return i
			}
			i++
			continue
		}
		if branch {
			end := -1
			switch source[i] {
			case '{':
				end = formattedBraceEnd(source, i)
			case '%':
				end = formattedInterpolationEnd(source, i)
			}
			if end >= 0 {
				i = end
			}
			continue
		}
		switch source[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 {
				branch = true
			}
		}
	}
	return -1
}

func formattedConditionalStart(source string, start, next int, policy SyntaxPolicy) bool {
	if next < 0 {
		return false
	}
	body := source[start+2 : next]
	question := formattedConditionalDelimiter(body, '?')
	if question < 0 {
		return false
	}
	condition := TrimSyntaxSpace(body[:question], policy)
	if condition == "" {
		return false
	}
	store := NewExprStore()
	_, ok := ParseExecutionExpressionWithPolicy(&store, condition, policy)
	return ok
}

func formattedInterpolationEnd(source string, start int) int {
	return formattedInterpolationEndDepth(source, start, DefaultSyntaxPolicy(), 0)
}

// FormattedInterpolationEnd finds the closing percent after an interpolation's opening percent.
func FormattedInterpolationEnd(source string, start int) int {
	if start < 0 || start > len(source) {
		return -1
	}
	return formattedInterpolationEndDepth(source, start-1, DefaultSyntaxPolicy(), 0)
}

func formattedInterpolationEndDepth(source string, start int, policy SyntaxPolicy, nesting int) int {
	if nesting >= 64 {
		return -1
	}
	depth := 0
	quoted, escaped := false, false
	for i := start + 1; i < len(source); i++ {
		ch := source[i]
		if quoted {
			switch {
			case escaped:
				escaped = false
			case ch == '\\':
				escaped = true
			case ch == '"':
				quoted = false
			}
			continue
		}
		if ch == '@' && i+1 < len(source) && source[i+1] == '"' {
			end := formattedStringEndDepth(source, i, policy, nesting+1)
			if end < 0 {
				return -1
			}
			i = end
			continue
		}
		if ch == '"' {
			quoted = true
			continue
		}
		switch ch {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '%':
			if depth > 0 && topLevelModuloPercent(source, i) {
				continue
			}
			return i
		}
	}
	return -1
}

func formattedBraceEnd(source string, start int) int {
	depth := 0
	quoted, escaped := false, false
	for i := start; i < len(source); i++ {
		ch := source[i]
		if quoted {
			switch {
			case escaped:
				escaped = false
			case ch == '\\':
				escaped = true
			case ch == '"':
				quoted = false
			}
			continue
		}
		if ch == '"' {
			quoted = true
			continue
		}
		switch ch {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func syntaxWordTokenWithPolicy(source string, start int, policy SyntaxPolicy) (SyntaxToken, int, bool) {
	i := start
	first, firstKnown := false, false
	for i < len(source) {
		r, size := utf8.DecodeRuneInString(source[i:])
		if r == ';' {
			if !policy.PreserveSimpleStringSemicolons {
				break
			}
			if !firstKnown {
				first, firstKnown = start == skipSyntaxSpaceWithPolicy(source, 0, policy), true
			}
			if first && i > start {
				break
			}
		}
		if isSyntaxSpace(r, policy) || r == '"' || IsSyntaxPunct(r) {
			break
		}
		i += size
	}
	return SyntaxToken{TokenWord, source[start:i], start, i - start}, i, true
}

func IsSyntaxSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\u3000'
}

func IsSyntaxSpaceWithPolicy(r rune, policy SyntaxPolicy) bool {
	return isSyntaxSpace(r, policy)
}

func isSyntaxSpace(r rune, policy SyntaxPolicy) bool {
	if r == '\u3000' && !policy.AllowFullWidthSpace {
		return false
	}
	return IsSyntaxSpace(r)
}

func IsSyntaxPunct(r rune) bool {
	switch r {
	case '@', ':', '$', '[', ']', '(', ')', ',', '{', '}', '+', '-', '*', '/',
		'%', '!', '<', '>', '=', '&', '|', '?', '#':
		return true
	default:
		return false
	}
}

func ParseStatement(raw string) Statement {
	return ParseStatementWithPolicy(raw, DefaultSyntaxPolicy())
}

func statementSyntaxPolicy(raw string, policy SyntaxPolicy) SyntaxPolicy {
	start := skipSyntaxSpaceWithPolicy(raw, 0, policy)
	if start >= len(raw) {
		return policy
	}
	end := start
	for end < len(raw) {
		r, size := utf8.DecodeRuneInString(raw[end:])
		if isSyntaxSpace(r, policy) || IsSyntaxPunct(r) || r == ';' || r == '"' {
			break
		}
		end += size
	}
	if end > start && preservesRawTextSemicolons(strings.ToUpper(raw[start:end])) {
		policy.PreserveSimpleStringSemicolons = true
	}
	return policy
}

func preservesRawTextSemicolons(command string) bool {
	if strings.HasPrefix(command, "PRINTFORMS") || strings.HasPrefix(command, "PRINTSINGLEFORMS") {
		return false
	}
	if isSimplePrintCommand(command) || strings.HasPrefix(command, "PRINTFORM") ||
		strings.HasPrefix(command, "PRINTPLAINFORM") || strings.HasPrefix(command, "PRINTSINGLEFORM") {
		return true
	}
	switch command {
	case "DATAFORM", "DEBUGPRINTFORM", "DEBUGPRINTFORML", "DRAWLINEFORM", "ENCODETOUNI", "PUTFORM", "REMOVEBGIMAGE", "REUSELASTLINE", "RETURNFORM", "SETBGIMAGE", "STRLENFORM", "STRLENFORMU", "THROW":
		return true
	default:
		return false
	}
}

func isSimplePrintCommand(command string) bool {
	if !strings.HasPrefix(command, "PRINT") {
		return false
	}
	if strings.HasPrefix(command, "PRINTBUTTON") || command == "PRINTCPERLINE" || command == "PRINTCLENGTH" {
		return false
	}
	suffix := strings.TrimPrefix(command, "PRINT")
	for _, prefix := range []string{"V", "S", "FORM", "DATA", "PLAINFORM", "SINGLEV", "SINGLES", "SINGLEFORM", "_"} {
		if strings.HasPrefix(suffix, prefix) {
			return false
		}
	}
	return true
}

func ParseStatementWithPolicy(raw string, policy SyntaxPolicy) Statement {
	raw, _, _ = NormalizeLeadingSourceMarkers(raw, policy)
	policy = statementSyntaxPolicy(raw, policy)
	first, second, last, rest, count, hasSecond, hasRest, ok := syntaxStatementTokens(raw, policy)
	if !ok {
		return Statement{}
	}
	end := last.Byte + last.Width
	statement := Statement{
		Text: TrimSyntaxSpace(raw[:end], policy), First: first.Text,
		FirstKind: first.Kind, TokenCount: uint16(min(count, int(^uint16(0)))),
	}
	if named, ok := syntaxNamedStatement(statement, first, second, hasSecond); ok {
		return named
	}
	if hasSecond && (first.Text == "+" || first.Text == "-") && second.Text == first.Text && second.Byte == first.Byte+first.Width {
		statement.Kind = StatementCommand
		return statement
	}
	if first.Text == "[" && hasSecond && second.Byte != first.Byte+first.Width {
		return statement
	}
	command, operand, hasOperand, ok := syntaxStatementCommand(first, second, rest, hasSecond, hasRest)
	if !ok {
		return statement
	}
	statement.Kind, statement.Command = command.kind, command.name
	if first.Text == "#" && hasSecond && policy.Markers == SourceMarkersModern && !policy.CaseSensitive {
		statement.Command = "#" + OrdinalIgnoreCaseFold(second.Text)
	}
	if policy.CaseSensitive || policy.CommandCaseSensitive {
		if first.Kind == TokenWord {
			statement.Command = first.Text
		} else if first.Text == "#" && hasSecond {
			statement.Command = "#" + second.Text
		}
	}
	if hasOperand {
		statement.Operands = syntaxStatementOperands(raw, first.Text == "[", operand, last, end, policy)
		statement.OperandStart = uint32(operand.Byte - first.Byte)
		if policy.PreserveSimpleStringSemicolons && operand.Byte == first.Byte+first.Width && raw[operand.Byte] == ';' {
			start := skipSyntaxSpaceWithPolicy(raw, operand.Byte+1, policy)
			statement.Operands = TrimSyntaxSpace(raw[start:end], policy)
			statement.OperandStart = uint32(start - first.Byte)
		}
	}
	if IsStaticCall(statement.Command) || IsStaticLocalJump(statement.Command) {
		if hasOperand && operand.Kind == TokenWord {
			statement.Target = operand.Text
		}
	}
	return statement
}

func syntaxStatementTokens(raw string, policy SyntaxPolicy) (first, second, last, rest SyntaxToken, count int, hasSecond, hasRest, ok bool) {
	cursor := NewSyntaxCursorWithPolicy(raw, policy)
	first, ok = cursor.Next()
	if !ok {
		return
	}
	last, count = first, 1
	second, hasSecond = cursor.Next()
	if hasSecond {
		last, count = second, 2
	}
	for {
		current, next := cursor.Next()
		if !next {
			return
		}
		if !hasRest {
			rest, hasRest = current, true
		}
		last, count = current, count+1
	}
}

func syntaxNamedStatement(statement Statement, first, second SyntaxToken, hasSecond bool) (Statement, bool) {
	if !hasSecond || second.Kind != TokenWord {
		return Statement{}, false
	}
	switch first.Text {
	case "@":
		statement.Kind, statement.Name = StatementFunction, second.Text
		return statement, true
	case "$":
		statement.Kind, statement.Name = StatementLabel, second.Text
		return statement, true
	default:
		return Statement{}, false
	}
}

type syntaxCommand struct {
	kind StatementKind
	name string
}

func syntaxStatementCommand(first, second, rest SyntaxToken, hasSecond, hasRest bool) (syntaxCommand, SyntaxToken, bool, bool) {
	if first.Text == "#" && hasSecond {
		return syntaxCommand{StatementDirective, "#" + strings.ToUpper(second.Text)}, rest, hasRest, true
	}
	if first.Text == "[" && hasSecond && second.Kind == TokenWord {
		return syntaxCommand{StatementDirective, second.Text}, rest, hasRest, true
	}
	if first.Kind == TokenWord {
		return syntaxCommand{StatementCommand, strings.ToUpper(first.Text)}, second, hasSecond, true
	}
	return syntaxCommand{}, SyntaxToken{}, false, false
}

func syntaxStatementOperands(raw string, bracket bool, operand, last SyntaxToken, end int, policy SyntaxPolicy) string {
	if bracket && last.Text == "]" {
		return TrimSyntaxSpace(raw[operand.Byte:last.Byte], policy)
	}
	return TrimSyntaxSpace(raw[operand.Byte:end], policy)
}

func IsStaticLocalJump(command string) bool {
	switch command {
	case "GOTO", "TRYGOTO", "TRYCGOTO":
		return true
	default:
		return false
	}
}

func IsStaticCall(command string) bool {
	switch command {
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP":
		return true
	default:
		return false
	}
}
