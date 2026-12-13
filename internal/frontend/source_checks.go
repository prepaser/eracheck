package frontend

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func collectSourceGotoTargets(source model.SourceFile, lines []model.SourceLine, policy model.SyntaxPolicy) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	fn := ""
	for _, line := range lines {
		if !line.Analyze || line.Statement == 0 {
			continue
		}
		statement := source.StatementAt(line.Statement)
		if statement.Kind == model.StatementFunction {
			fn = statement.Name
			if !policy.CaseSensitive {
				fn = strings.ToUpper(fn)
			}
			continue
		}
		if statement.Command != "GOTO" || statement.Target == "" || fn == "" {
			continue
		}
		if out[fn] == nil {
			out[fn] = map[string]bool{}
		}
		target := statement.Target
		if !policy.CaseSensitive {
			target = strings.ToUpper(target)
		}
		out[fn][target] = true
	}
	return out
}

func rawTextCommand(command string) bool {
	if strings.HasPrefix(command, "PRINT") || strings.HasPrefix(command, "DEBUGPRINT") {
		return true
	}
	if rawFormStringCommand(command) {
		return true
	}
	switch command {
	case "CUSTOMDRAWLINE", "DATA", "DATALIST", "STRLEN", "STRLENU":
		return true
	}
	return false
}

func rawTextBuiltin(command string) bool {
	spec, ok := contracts.BuiltinView(command)
	return ok && spec.Kind&contracts.BuiltinCommand != 0 && rawTextCommand(command)
}

func rawFormStringCommand(command string) bool {
	switch command {
	case "DATAFORM", "DRAWLINEFORM", "ENCODETOUNI", "PUTFORM", "REMOVEBGIMAGE",
		"REUSELASTLINE", "RETURNFORM", "SETBGIMAGE", "STRLENFORM", "STRLENFORMU", "THROW":
		return true
	}
	return (strings.HasPrefix(command, "PRINT") || strings.HasPrefix(command, "DEBUGPRINT")) &&
		strings.Contains(command, "FORM") && !strings.Contains(command, "FORMS")
}

func debugOnlyCommand(command string) bool {
	switch command {
	case "ASSERT", "DEBUGPRINT", "DEBUGPRINTL", "DEBUGPRINTFORM", "DEBUGPRINTFORML", "DEBUGCLEAR":
		return true
	}
	return false
}

func rawAssignment(line string) bool {
	eq := assignmentEqual(line)
	return eq >= 0 && !strings.HasSuffix(strings.TrimSpace(line[:eq]), "'")
}

func evaluatedExpressionSyntaxInvalid(statement model.Statement, request Request, policy model.SyntaxPolicy) bool {
	expressionPolicy, known := request.ExpressionPolicies[statement.Command]
	if !known && statement.Command != "FOR" && statement.Command != "CASE" {
		return false
	}
	if !known {
		expressionPolicy = model.ExpressionPolicy{Mode: model.ExpressionEvaluationTopLevel}
	}
	if expressionPolicy.DebugOnly && !request.Debug {
		return false
	}
	if operation, _ := formOperation(statement.Command); operation != model.FormOperationNone {
		return false
	}
	spans := evaluatedOperandSpansWithSyntaxPolicy(statement, expressionPolicy, true, request.Debug, policy)
	if statement.Command == "FOR" {
		if len(spans) > 0 {
			spans = spans[1:]
		}
	}
	for _, span := range spans {
		if span.start < 0 || span.end < span.start || span.end > len(statement.Text) {
			continue
		}
		value := model.TrimSyntaxSpace(statement.Text[span.start:span.end], policy)
		if printValueExpressionCommand(statement.Command) && strings.HasPrefix(value, "'") {
			continue
		}
		invalid, adjacent := model.ExpressionLexicalIssues(statement.Text[span.start:span.end], policy)
		if invalid || adjacent || model.HasInvalidNegatedPostfix(value, policy) {
			return true
		}
	}
	return false
}

func expressionSyntaxCommand(command string) bool {
	if frontendExpressionCommand(command) {
		return true
	}
	if command == "FOR" || command == "CASE" {
		return true
	}
	return printValueExpressionCommand(command)
}

func printValueExpressionCommand(command string) bool {
	rest, ok := strings.CutPrefix(command, "PRINT")
	if !ok {
		return false
	}
	rest, _ = strings.CutPrefix(rest, "SINGLE")
	rest, ok = strings.CutPrefix(rest, "V")
	return ok && strings.IndexFunc(rest, func(r rune) bool { return !strings.ContainsRune("KDLWN", r) }) < 0
}

func printStringExpressionCommand(command string) bool {
	rest, ok := strings.CutPrefix(command, "PRINT")
	if !ok {
		return false
	}
	rest = strings.TrimPrefix(rest, "SINGLE")
	rest = strings.TrimPrefix(rest, "FORM")
	rest, ok = strings.CutPrefix(rest, "S")
	return ok && strings.IndexFunc(rest, func(r rune) bool { return !strings.ContainsRune("KDLWN", r) }) < 0
}

func assignmentEqual(source string) int {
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
		if source[i] != '=' || i+1 < len(source) && source[i+1] == '=' ||
			i > 0 && strings.ContainsRune("=!<>", rune(source[i-1])) {
			continue
		}
		return i
	}
	return -1
}

func doubleEqualTargetSpan(source string) (int, int, bool) {
	quoted, escaped := false, false
	for i := 0; i+1 < len(source); i++ {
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
		if source[i:i+2] != "==" {
			continue
		}
		left := source[:i]
		start := len(left) - len(strings.TrimLeftFunc(left, model.IsSyntaxSpace))
		end := len(strings.TrimRightFunc(left, model.IsSyntaxSpace))
		return start, end, start < end
	}
	return 0, 0, false
}

func syntaxIssues(source string, printValue bool) (bool, string) {
	s := syntaxScanner{}
	for i := 0; i < len(source); i++ {
		if printValue && !s.quoted && source[i] == '\'' {
			i = printValueRawEnd(source, i) - 1
			continue
		}
		if !s.quoted && source[i] == '\\' && i+1 < len(source) && source[i+1] == '@' {
			end := formattedRegionEnd(source, i)
			if end < 0 {
				return false, "malformed formatted expression"
			}
			i = formattedRegionClose(source, end)
			continue
		}
		if !s.quoted && source[i] == '@' && i+1 < len(source) && source[i+1] == '"' {
			if end := formattedStringEnd(source, i); end >= 0 {
				i = end
				continue
			}
			if strings.IndexByte(source[i+2:], '"') >= 0 {
				return false, "malformed formatted string"
			}
		}
		if s.quoted {
			s.consumeQuote(source[i])
			continue
		}
		if source[i] == '"' {
			s.quoted = true
			continue
		}
		s.consumeDelimiter(source[i])
	}
	if s.quoted {
		return true, ""
	}
	if s.delimiterError != "" {
		return false, s.delimiterError
	}
	if s.depth > 0 {
		return false, "unclosed delimiter"
	}
	return false, ""
}

func malformedFormattedSyntax(source string) bool {
	return malformedFormattedSyntaxWithCommand(source, model.ParseStatement(source).Command)
}

func malformedFormattedSyntaxWithCommand(source, command string) bool {
	if rawFormStringCommand(command) {
		for i := 0; i < len(source); i++ {
			switch source[i] {
			case '\\':
				if i+1 >= len(source) {
					return true
				}
				if source[i+1] != '@' {
					i++
					continue
				}
				end := formattedRegionEnd(source, i)
				if end < 0 {
					return true
				}
				i = formattedRegionClose(source, end)
			case '{':
				end := matchingDelimiter(source, i, '{', '}')
				if end < 0 {
					return true
				}
				i = end
			case '%':
				end := nextFormPercent(source, i+1)
				if end < 0 {
					return true
				}
				i = end
			}
		}
		return false
	}
	printValue := printValueExpressionCommand(command)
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
		if printValue && source[i] == '\'' {
			i = printValueRawEnd(source, i) - 1
			continue
		}
		if source[i] == '"' {
			quoted = true
			continue
		}
		if source[i] == '\\' && i+1 < len(source) && source[i+1] == '@' {
			end := formattedRegionEnd(source, i)
			if end < 0 {
				return true
			}
			i = formattedRegionClose(source, end)
			continue
		}
		if source[i] == '\\' && i+1 < len(source) {
			i++
			continue
		}
		if source[i] == '@' && i+1 < len(source) && source[i+1] == '"' {
			end := formattedStringEnd(source, i)
			if end < 0 {
				return true
			}
			i = end
		}
	}
	return false
}

type syntaxScanner struct {
	stack           [16]byte
	depth           int
	overflow        []byte
	delimiterError  string
	quoted, escaped bool
}

func (s *syntaxScanner) consumeQuote(ch byte) {
	switch {
	case s.escaped:
		s.escaped = false
	case ch == '\\':
		s.escaped = true
	case ch == '"':
		s.quoted = false
	}
}

func (s *syntaxScanner) consumeDelimiter(ch byte) {
	switch ch {
	case '(', '[', '{':
		s.open(ch)
	case ')', ']', '}':
		s.close(ch)
	}
}

func (s *syntaxScanner) open(ch byte) {
	if s.depth < len(s.stack) {
		s.stack[s.depth] = ch
	} else {
		s.overflow = append(s.overflow, ch)
	}
	s.depth++
}

func (s *syntaxScanner) close(ch byte) {
	if s.depth == 0 {
		s.mismatch()
		return
	}
	var open byte
	if s.depth <= len(s.stack) {
		open = s.stack[s.depth-1]
	} else {
		open = s.overflow[s.depth-len(s.stack)-1]
		s.overflow = s.overflow[:len(s.overflow)-1]
	}
	if !delimiterBytesMatch(open, ch) {
		s.mismatch()
	}
	s.depth--
}

func (s *syntaxScanner) mismatch() {
	if s.delimiterError == "" {
		s.delimiterError = "mismatched closing delimiter"
	}
}

func delimiterBytesMatch(open, close byte) bool {
	return open == '(' && close == ')' || open == '[' && close == ']' || open == '{' && close == '}'
}

func formattedStringEnd(source string, start int) int {
	return formattedStringEndWithPolicy(source, start, model.DefaultSyntaxPolicy())
}

func formattedStringEndWithPolicy(source string, start int, policy model.SyntaxPolicy) int {
	return formattedStringEndMode(source, start, policy, false)
}

func formattedStringEndMode(source string, start int, policy model.SyntaxPolicy, lexical bool) int {
	for i := start + 2; i < len(source); i++ {
		switch source[i] {
		case '\\':
			if i+1 < len(source) && source[i+1] == '@' {
				end := formattedRegionEndMode(source, i, policy, lexical)
				if end < 0 {
					return -1
				}
				i = end
			} else {
				i = formattedEscapeEnd(source, i)
			}
		case '%':
			end := nextFormPercent(source, i+1)
			if end < 0 {
				return -1
			}
			i = end
		case '{':
			end := matchingDelimiter(source, i, '{', '}')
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
	if at+1 < len(source) && source[at+1] == '@' {
		if end := formattedRegionEnd(source, at); end >= 0 {
			return formattedRegionClose(source, end)
		}
	}
	return at + 1
}

func matchingDelimiter(source string, start int, open, close byte) int {
	depth := 0
	quoted, escaped := false, false
	for i := start; i < len(source); i++ {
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
		switch source[i] {
		case '"':
			quoted = true
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func nextFormPercent(source string, start int) int {
	return model.FormattedInterpolationEnd(source, start)
}
