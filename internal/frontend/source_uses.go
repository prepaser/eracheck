package frontend

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func compactIndexUses(statement model.Statement, context statementCompactContext) model.IndexUseRange {
	if !rawFormStringCommand(statement.Command) {
		if source, _, changed := model.NormalizeSourceMarkers(statement.Text, context.syntaxPolicy); changed {
			statement.Text = source
			statement.Operands = source[operandStart(statement):]
		}
	}
	spans := []callArgumentSpan{{0, len(statement.Text)}}
	if context.expressionPolicy.DebugOnly && !context.debug {
		return model.IndexUseRange{}
	}
	if context.policyKnown {
		switch context.expressionPolicy.Mode {
		case model.ExpressionEvaluationNone, model.ExpressionEvaluationFormatted, model.ExpressionEvaluationEagerPrefix, model.ExpressionEvaluationFirst:
			spans = evaluatedOperandSpansWithSyntaxPolicy(statement, context.expressionPolicy, true, context.debug, context.syntaxPolicy)
		}
	}
	if allowFormattedFragments(statement.Command, context.expressionPolicy, context.policyKnown) {
		formatted := formattedStringExpressionSpansWithPolicy(statement.Text, context.syntaxPolicy)
		if context.expressionPolicy.Mode == model.ExpressionEvaluationFormatted {
			formatted = formattedExpressionSpansWithPolicy(statement.Text, context.syntaxPolicy)
		}
		spans = appendUniqueExpressionSpans(spans, formatted)
	}
	var uses []model.IndexUseRecord
	for _, span := range spans {
		source := statement.Text
		if normalized, _, changed := model.NormalizeSourceMarkers(source[span.start:span.end], context.syntaxPolicy); changed {
			source = source[:span.start] + normalized + source[span.end:]
		}
		cursor := callTokenCursor{source: source[:span.end], at: span.start, policy: context.syntaxPolicy}
		previous, hasPrevious := callToken{}, false
		for {
			name, ok := cursor.next()
			if !ok {
				break
			}
			eligible := name.kind == model.TokenWord && (!hasPrevious || previous.text != ":")
			previous, hasPrevious = name, true
			if !eligible {
				continue
			}
			indexCursor := cursor
			if qualified, ok := qualifiedIndexName(name, &indexCursor); ok {
				name, cursor = qualified, indexCursor
			}
			if use, ok := compactIndexUse(name, cursor, cursor.source, context.text, context.builder, context.syntaxPolicy); ok {
				uses = append(uses, use)
			}
		}
	}
	return context.builder.AddIndexUses(uses)
}

func appendUniqueExpressionSpans(base []callArgumentSpan, extra []expressionSpan) []callArgumentSpan {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[expressionSpan]struct{}, len(base)+len(extra))
	for _, existing := range base {
		seen[expressionSpan(existing)] = struct{}{}
	}
	for _, candidate := range extra {
		if _, exists := seen[candidate]; exists {
			continue
		}
		base = append(base, callArgumentSpan(candidate))
		seen[candidate] = struct{}{}
	}
	return base
}

func compactIndexUse(name callToken, cursor callTokenCursor, source string, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) (model.IndexUseRecord, bool) {
	colon, ok := cursor.next()
	if !ok || colon.text != ":" {
		return model.IndexUseRecord{}, false
	}
	indices, end, complete := compactIndexParts(source, &cursor, colon.at+1, text, builder, policy)
	if len(indices) == 0 {
		return model.IndexUseRecord{}, false
	}
	if len(indices) > int(^uint16(0)) {
		return model.IndexUseRecord{}, false
	}
	start, count := builder.Expressions().AddArgs(indices)
	expression := builder.Expressions().Add(model.ExprNode{
		Kind: model.ExprArray, Data: uint64(builder.Intern(name.text)), Left: model.ExprID(start), Count: uint16(count),
	})
	complete = complete && name.at <= 1<<16-1 && end-name.at <= 1<<8-1
	flags := indexUseFlags(name.text, complete)
	return model.IndexUseRecord{
		Expression: expression, Offset: uint16(min(name.at, 1<<16-1)), Length: uint8(min(end-name.at, 1<<8-1)), Flags: flags,
	}, true
}

func compactIndexParts(source string, cursor *callTokenCursor, end int, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) ([]model.ExprID, int, bool) {
	var indices []model.ExprID
	complete := true
	for {
		part, partEnd, parsed := compactIndexPart(source, cursor, text, builder, policy)
		if !parsed {
			return indices, end, false
		}
		indices, end = append(indices, part), partEnd
		afterPart := *cursor
		next, exists := afterPart.next()
		if !exists || next.text != ":" {
			return indices, end, complete
		}
		*cursor = afterPart
	}
}

func indexUseFlags(name string, complete bool) model.IndexUseFlags {
	flags := model.IndexUseFlags(0)
	if complete {
		flags |= model.IndexUseComplete
	}
	if model.IsCharacterVariable(name) {
		flags |= model.IndexUseCharacter
	}
	return flags
}

func compactIndexPart(source string, cursor *callTokenCursor, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) (model.ExprID, int, bool) {
	part, ok := cursor.next()
	if !ok {
		return 0, cursor.at, false
	}
	start, end := part.at, cursor.at
	if part.text == "+" || part.text == "-" || part.text == "~" || part.text == "!" {
		next, exists := cursor.next()
		if !exists || next.kind != model.TokenWord {
			return 0, end, false
		}
		end = cursor.at
		if callEnd, ok := compactIndexCallEnd(source, cursor); ok {
			end = callEnd
		}
	} else if part.text == "(" {
		close := matchingCallParen(source[start:])
		if close < 0 {
			return 0, end, false
		}
		end = start + close + 1
		cursor.at = end
	} else if part.kind == model.TokenWord {
		peek := *cursor
		next, exists := peek.next()
		if exists && next.text == "(" {
			close := matchingCallParen(source[next.at:])
			if close < 0 {
				return 0, next.at, false
			}
			end = next.at + close + 1
			cursor.at = end
		}
	} else {
		return 0, end, false
	}
	operand := builder.AddOperandWithPolicy(builder.SliceText(text, uint32(start), uint32(end-start)), policy)
	record, ok := builder.Reader().Operand(operand)
	return record.Expr, end, ok && record.Parsed()
}

func compactIndexCallEnd(source string, cursor *callTokenCursor) (int, bool) {
	peek := *cursor
	next, ok := peek.next()
	if !ok || next.text != "(" {
		return 0, false
	}
	close := matchingCallParen(source[next.at:])
	if close < 0 {
		return 0, false
	}
	end := next.at + close + 1
	cursor.at = end
	return end, true
}

func qualifiedIndexName(name callToken, cursor *callTokenCursor) (callToken, bool) {
	peek := *cursor
	if at, ok := peek.next(); !ok || at.text != "@" {
		return callToken{}, false
	}
	owner, ok := peek.next()
	if !ok || owner.kind != model.TokenWord {
		return callToken{}, false
	}
	*cursor = peek
	return callToken{kind: model.TokenWord, text: name.text + "@" + owner.text, at: name.at}, true
}

func compactFormTarget(statement model.Statement, command string, forceAmbiguous bool, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) model.FormTargetID {
	operation, optional := formOperation(command)
	if operation == model.FormOperationNone && !forceAmbiguous {
		return 0
	}
	start, end, rest, complete := formTargetBounds(statement.Operands, policy)
	base := int(operandStart(statement))
	parts, ambiguous := compactFormParts(statement.Operands, start, end, base, text, builder, policy)
	arguments := compactFormArguments(statement.Operands, rest, base, text, builder, policy)
	hasArguments, hasSubname := formTargetSyntax(statement.Operands)
	return builder.AddFormTarget(model.FormTargetRecord{
		Parts: builder.AddFormParts(parts), Arguments: builder.AddOperandRange(arguments),
		Operation: operation, Optional: optional, HasArguments: hasArguments, HasSubname: hasSubname,
		Complete: complete, Ambiguous: forceAmbiguous || ambiguous || !complete,
	})
}

func formTargetSyntax(source string) (arguments, subname bool) {
	quoted, escaped := false, false
	for i := 0; i < len(source); i++ {
		r := rune(source[i])
		switch {
		case escaped:
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == '%':
			if end := nextFormPercent(source, i+1); end >= 0 {
				i = end
			}
		case r == '{':
			if end := matchingDelimiter(source, i, '{', '}'); end >= 0 {
				i = end
			}
		case r == ',' || r == '(':
			arguments = true
		case r == '[':
			rename := i+1 < len(source) && source[i+1] == '[' || i > 0 && source[i-1] == '['
			subname = subname || !rename
		}
	}
	return arguments, subname
}

func formOperation(command string) (model.FormOperation, bool) {
	optional := strings.HasPrefix(command, "TRY")
	switch command {
	case "CALLFORM", "TRYCALLFORM", "TRYCCALLFORM":
		return model.FormOperationCall, optional
	case "CALLFORMF", "TRYCALLFORMF", "TRYCCALLFORMF":
		return model.FormOperationCallF, optional
	case "JUMPFORM", "TRYJUMPFORM", "TRYCJUMPFORM":
		return model.FormOperationJump, optional
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM":
		return model.FormOperationGoto, optional
	default:
		return model.FormOperationNone, false
	}
}

func formTargetBounds(source string, policy model.SyntaxPolicy) (start, end, rest int, complete bool) {
	start = len(source) - len(strings.TrimLeftFunc(source, func(r rune) bool {
		return model.IsSyntaxSpaceWithPolicy(r, policy)
	}))
	depth, quoted, escaped := 0, false, false
	for i := start; i < len(source); {
		c, size := utf8.DecodeRuneInString(source[i:])
		if quoted {
			quoted, escaped = consumeFormQuote(c, escaped)
			i += size
			continue
		}
		if c == '"' {
			quoted = true
			i += size
			continue
		}
		if c == '%' && depth == 0 {
			end := nextFormPercent(source, i+size)
			if end < 0 {
				return start, len(source), len(source), false
			}
			i = end + 1
			continue
		}
		if c == '[' && depth == 0 && (i == start || source[i-1] != '[') && (i+size >= len(source) || source[i+size] != '[') {
			return start, i, i, true
		}
		nextDepth, stop, valid := formTargetDelimiter(c, depth)
		if stop || formTargetWhitespace(c, depth, policy) {
			return start, i, i, valid
		}
		depth = nextDepth
		i += size
	}
	return start, len(source), len(source), depth == 0 && !quoted
}

func formTargetWhitespace(ch rune, depth int, policy model.SyntaxPolicy) bool {
	return depth == 0 && model.IsSyntaxSpaceWithPolicy(ch, policy)
}

func consumeFormQuote(ch rune, escaped bool) (bool, bool) {
	if escaped {
		return true, false
	}
	if ch == '\\' {
		return true, true
	}
	return ch != '"', false
}

func formTargetDelimiter(ch rune, depth int) (int, bool, bool) {
	switch ch {
	case '{':
		return depth + 1, false, true
	case '}':
		if depth == 0 {
			return depth, true, false
		}
		return depth - 1, false, true
	case '(', ',':
		return depth, depth == 0, true
	default:
		return depth, false, true
	}
}

func compactFormParts(source string, start, end, base int, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) ([]model.FormPartRecord, bool) {
	var parts []model.FormPartRecord
	ambiguous := false
	literal := start
	flush := func(until int) {
		if until > literal {
			parts = append(parts, model.FormPartRecord{Text: builder.SliceText(text, uint32(base+literal), uint32(until-literal))})
		}
	}
	for i := start; i < end; i++ {
		var close int
		switch source[i] {
		case '{':
			close = matchingSourceDelimiter(source, i, end, '{', '}')
		case '%':
			close = nextFormPercent(source, i+1)
		default:
			continue
		}
		if close < 0 || close >= end {
			ambiguous = true
			continue
		}
		flush(i)
		part := builder.SliceText(text, uint32(base+i+1), uint32(close-i-1))
		expression := builder.AddOperandWithPolicy(part, policy)
		if operand, ok := builder.Reader().Operand(expression); !ok || !operand.Parsed() {
			ambiguous = true
		}
		parts = append(parts, model.FormPartRecord{Expression: expression, Numeric: source[i] == '{'})
		i, literal = close, close+1
	}
	flush(end)
	return parts, ambiguous
}

func compactFormArguments(source string, rest, base int, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) []model.OperandID {
	if rest < len(source) && source[rest] == '[' {
		close := matchingSourceDelimiter(source, rest, len(source), '[', ']')
		if close < 0 {
			return nil
		}
		rest = close + 1
	}
	for rest < len(source) {
		r, size := utf8.DecodeRuneInString(source[rest:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) && r != ',' {
			break
		}
		rest += size
	}
	end := len(source)
	if rest < end && source[rest] == '(' {
		rest++
		if end > rest && source[end-1] == ')' {
			end--
		}
	}
	if model.TrimSyntaxSpace(source[rest:end], policy) == "" {
		return nil
	}
	cursor := model.NewTopLevelCursor(source[rest:end])
	var operands []model.OperandID
	for {
		_, start, stop, ok := cursor.Next()
		if !ok {
			return operands
		}
		operands = append(operands, builder.AddOperandWithPolicy(builder.SliceText(text,
			uint32(base+rest+start), uint32(stop-start)), policy))
	}
}

func matchingSourceDelimiter(source string, start, end int, open, close byte) int {
	depth := 0
	quoted, escaped := false, false
	for i := start; i < end; i++ {
		if quoted {
			if escaped {
				escaped = false
				continue
			}
			switch source[i] {
			case '\\':
				escaped = true
			case '"':
				quoted = false
			}
			continue
		}
		if source[i] == '"' {
			quoted = true
			continue
		}
		switch source[i] {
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
