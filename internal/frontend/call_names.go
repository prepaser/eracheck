package frontend

import (
	"math"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type callToken struct {
	kind model.TokenKind
	text string
	at   int
}

type callTokenCursor struct {
	source string
	at     int
	policy model.SyntaxPolicy
}

type expressionCallSyntax struct {
	target            string
	arguments         []callArgumentSpan
	start, end        int
	formattedDeferred bool
}

type callArgumentSpan struct {
	start, end int
}

func evaluatedOperandSpansWithAssignment(statement model.Statement, policy model.ExpressionPolicy, policyKnown, debug bool, syntaxPolicy model.SyntaxPolicy, assignment model.AssignmentParts) []callArgumentSpan {
	if policy.DebugOnly && !debug {
		return nil
	}
	if _, arguments, ok := bracketCallSpans(statement, syntaxPolicy); ok {
		return arguments
	}
	if spans := stringAssignmentEvaluatedSpans(statement, syntaxPolicy, assignment); len(spans) != 0 {
		return spans
	}
	if !policyKnown && assignment.Operator != "" && assignment.Operator != "'=" {
		equal := assignment.Equal
		spans := []callArgumentSpan{{equal + 1, len(statement.Text)}}
		for _, formatted := range formattedEvaluatedExpressionSpansWithPolicy(statement.Text[equal+1:], syntaxPolicy) {
			spans = appendUniqueExpressionSpans(spans, []expressionSpan{
				{start: equal + 1 + formatted.start, end: equal + 1 + formatted.end},
			})
		}
		return spans
	}
	base := int(operandStart(statement))
	switch policy.Mode {
	case model.ExpressionEvaluationFirst:
		return topLevelOperandSpans(statement.Operands, base, 1)
	case model.ExpressionEvaluationNone:
		if policyKnown {
			return nil
		}
		return topLevelOperandSpans(statement.Operands, base, -1)
	case model.ExpressionEvaluationTopLevel:
		return topLevelOperandSpans(statement.Operands, base, -1)
	case model.ExpressionEvaluationWhole:
		if model.TrimSyntaxSpace(statement.Operands, syntaxPolicy) != "" {
			return []callArgumentSpan{{base, base + len(statement.Operands)}}
		}
	case model.ExpressionEvaluationFormatted:
		spans := formattedExpressionSpansWithPolicy(statement.Text, syntaxPolicy)
		out := make([]callArgumentSpan, len(spans))
		for i, span := range spans {
			out[i] = callArgumentSpan(span)
		}
		return out
	case model.ExpressionEvaluationEagerPrefix:
		count := eagerOperandCountWithPolicy(statement, policy, syntaxPolicy)
		return topLevelOperandSpans(statement.Operands, base, count)
	}
	return nil
}

func stringAssignmentEvaluatedSpans(statement model.Statement, policy model.SyntaxPolicy, parts model.AssignmentParts) []callArgumentSpan {
	if parts.Operator != "'=" || rawTextBuiltin(statement.Command) {
		return nil
	}
	equal := parts.Equal
	targetStart, targetEnd := syntaxTrimBounds(statement.Text, 0, parts.Start, policy)
	var spans []callArgumentSpan
	if targetStart < targetEnd {
		spans = append(spans, callArgumentSpan{targetStart, targetEnd})
	}
	spans = append(spans, topLevelOperandSpans(statement.Text[equal+1:], equal+1, -1)...)
	for _, formatted := range stringAssignmentFormattedSpans(statement.Text[equal+1:], policy) {
		spans = appendUniqueExpressionSpans(spans, []expressionSpan{
			{start: equal + 1 + formatted.start, end: equal + 1 + formatted.end},
		})
	}
	return spans
}

func stringAssignmentFormattedSpans(source string, policy model.SyntaxPolicy) []expressionSpan {
	return quotedFormattedSpans(source, policy, false)
}

func quotedFormattedSpans(source string, policy model.SyntaxPolicy, construction bool) []expressionSpan {
	var spans []expressionSpan
	for i := 0; i < len(source); {
		if source[i] == '"' {
			i = callStringEnd(source, i+1)
			continue
		}
		if i+1 < len(source) && source[i:i+2] == `@"` {
			end := formattedStringEndWithPolicy(source, i, policy)
			if end < 0 {
				break
			}
			fields := formattedEvaluatedExpressionSpansWithPolicy(source[i+2:end], policy)
			if construction {
				fields = formattedExpressionSpansWithPolicy(source[i+2:end], policy)
			}
			for _, span := range fields {
				spans = append(spans, expressionSpan{start: i + 2 + span.start, end: i + 2 + span.end})
			}
			i = end + 1
			continue
		}
		i++
	}
	return spans
}

func printValueRawEnd(source string, start int) int {
	end := start + 1
	for end < len(source) && source[end] != ',' {
		if source[end] == '\\' && end+1 < len(source) {
			end++
		}
		end++
	}
	return end
}

func printValueFormattedSpans(source string, base int, policy model.SyntaxPolicy) []expressionSpan {
	var spans []expressionSpan
	for offset := 0; offset < len(source); {
		start, _ := syntaxTrimBounds(source, offset, len(source), policy)
		if start == len(source) {
			break
		}
		if source[start] == '\'' {
			end := printValueRawEnd(source, start)
			if end == len(source) {
				break
			}
			offset = end + 1
			continue
		}
		cursor := model.NewTopLevelCursor(source[offset:])
		_, begin, end, ok := cursor.Next()
		if !ok {
			break
		}
		for _, span := range quotedFormattedSpans(source[offset+begin:offset+end], policy, true) {
			spans = append(spans, expressionSpan{start: base + offset + begin + span.start, end: base + offset + begin + span.end})
		}
		offset += end
		if offset < len(source) {
			offset++
		}
	}
	return spans
}

func syntaxTrimBounds(source string, start, end int, policy model.SyntaxPolicy) (int, int) {
	for start < end {
		r, size := utf8.DecodeRuneInString(source[start:end])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		start += size
	}
	for end > start {
		r, size := utf8.DecodeLastRuneInString(source[start:end])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		end -= size
	}
	return start, end
}

func topLevelOperandSpans(source string, base, limit int) []callArgumentSpan {
	cursor := model.NewTopLevelCursor(source)
	var spans []callArgumentSpan
	for limit < 0 || len(spans) < limit {
		_, start, end, ok := cursor.Next()
		if !ok {
			break
		}
		spans = append(spans, callArgumentSpan{base + start, base + end})
	}
	return spans
}

func staticCallArgumentSpans(statement model.Statement) []callArgumentSpan {
	if !staticCallCommand(statement.Command) || statement.Target == "" {
		return nil
	}
	if _, arguments, ok := bracketCallSpans(statement, model.DefaultSyntaxPolicy()); ok {
		return arguments
	}
	trimmed, base := trimCallTarget(statement)
	if len(trimmed) < len(statement.Target) || !strings.EqualFold(trimmed[:len(statement.Target)], statement.Target) {
		return nil
	}
	rest := trimmed[len(statement.Target):]
	space := len(rest) - len(strings.TrimLeftFunc(rest, model.IsSyntaxSpace))
	rest, base = rest[space:], base+len(statement.Target)+space
	if rest == "" {
		return nil
	}
	rest, base, ok := unwrapCallArguments(rest, base)
	if !ok {
		return nil
	}
	if model.TrimSyntaxSpace(rest, model.DefaultSyntaxPolicy()) == "" {
		return nil
	}
	cursor := model.NewTopLevelCursor(rest)
	var spans []callArgumentSpan
	for {
		_, start, end, ok := cursor.Next()
		if !ok {
			break
		}
		spans = append(spans, callArgumentSpan{base + start, base + end})
	}
	if len(spans) > 0 && strings.HasSuffix(model.TrimSyntaxSpace(rest, model.DefaultSyntaxPolicy()), ",") {
		last := spans[len(spans)-1]
		if model.TrimSyntaxSpace(statement.Text[last.start:last.end], model.DefaultSyntaxPolicy()) == "" {
			spans = spans[:len(spans)-1]
		}
	}
	return spans
}

func bracketCallSpans(statement model.Statement, policy model.SyntaxPolicy) ([]callArgumentSpan, []callArgumentSpan, bool) {
	if !model.IsStaticCall(statement.Command) {
		if operation, _ := formOperation(statement.Command); operation == model.FormOperationNone {
			return nil, nil, false
		}
	}
	if !strings.Contains(statement.Operands, "[") {
		return nil, nil, false
	}
	parts, rest, complete := runtimelex.ParseFormTarget(statement.Operands)
	for rest < len(statement.Operands) {
		r, size := utf8.DecodeRuneInString(statement.Operands[rest:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		rest += size
	}
	if !complete || len(parts) == 0 || rest >= len(statement.Operands) || statement.Operands[rest] != '[' {
		return nil, nil, false
	}
	close := matchingSourceDelimiter(statement.Operands, rest, len(statement.Operands), '[', ']')
	if close < 0 {
		return nil, nil, false
	}
	base := int(operandStart(statement))
	subnames := topLevelOperandSpans(statement.Operands[rest+1:close], base+rest+1, -1)
	rest = close + 1
	for rest < len(statement.Operands) {
		r, size := utf8.DecodeRuneInString(statement.Operands[rest:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		rest += size
	}
	if rest == len(statement.Operands) {
		return subnames, nil, true
	}
	args, argsBase, ok := unwrapCallArguments(statement.Operands[rest:], base+rest)
	if !ok {
		return nil, nil, false
	}
	return subnames, topLevelOperandSpans(args, argsBase, -1), true
}

func trimCallTarget(statement model.Statement) (string, int) {
	source := statement.Operands
	trimmed := strings.TrimLeftFunc(source, model.IsSyntaxSpace)
	return trimmed, int(operandStart(statement)) + len(source) - len(trimmed)
}

func unwrapCallArguments(source string, base int) (string, int, bool) {
	switch source[0] {
	case '(':
		end := matchingCallParen(source)
		if end != len(source)-1 {
			return "", 0, false
		}
		return source[1:end], base + 1, true
	case ',':
		return source[1:], base + 1, true
	default:
		return source, base, true
	}
}

func staticCallCommand(command string) bool {
	return model.IsStaticCall(command)
}

func staticCallSuffixInvalid(statement model.Statement) bool {
	if !staticCallCommand(statement.Command) || statement.Target == "" {
		return false
	}
	rest := model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy())
	if len(rest) < len(statement.Target) || !strings.EqualFold(rest[:len(statement.Target)], statement.Target) {
		return false
	}
	rest = model.TrimSyntaxSpace(rest[len(statement.Target):], model.DefaultSyntaxPolicy())
	if rest == "" || rest[0] != '(' {
		return false
	}
	end := matchingCallParen(rest)
	return end < 0 || model.TrimSyntaxSpace(rest[end+1:], model.DefaultSyntaxPolicy()) != ""
}

func formCallSuffixInvalid(statement model.Statement, policy model.SyntaxPolicy) bool {
	operation, _ := formOperation(statement.Command)
	if operation == model.FormOperationNone {
		return false
	}
	_, rest, complete := runtimelex.ParseFormTarget(statement.Operands)
	if !complete || rest >= len(statement.Operands) {
		return false
	}
	tail := model.TrimSyntaxSpace(statement.Operands[rest:], policy)
	if tail == "" || tail[0] != '(' {
		return false
	}
	end := matchingCallParen(tail)
	return end < 0 || model.TrimSyntaxSpace(tail[end+1:], policy) != ""
}

func statementCallsWithPolicy(statement model.Statement, policy model.ExpressionPolicy, policyKnown, debug bool, syntaxPolicy model.SyntaxPolicy) []expressionCallSyntax {
	assignment, _ := model.ParseAssignmentParts(statement.Text, syntaxPolicy)
	return statementCallsWithAssignment(statement, policy, policyKnown, debug, syntaxPolicy, assignment)
}

func statementCallsWithAssignment(statement model.Statement, policy model.ExpressionPolicy, policyKnown, debug bool, syntaxPolicy model.SyntaxPolicy, assignment model.AssignmentParts) []expressionCallSyntax {
	if statement.Kind == model.StatementFunction || policy.DebugOnly && !debug {
		return nil
	}
	if policyKnown && policy.Mode == model.ExpressionEvaluationNone {
		return nil
	}
	changed := false
	if !rawFormStringCommand(statement.Command) {
		if source, _, normalized := model.NormalizeSourceMarkers(statement.Text, syntaxPolicy); normalized {
			statement.Text = source
			statement.Operands = source[operandStart(statement):]
			changed = true
		}
	}
	if policy.Mode == model.ExpressionEvaluationFirst {
		if changed {
			assignment, _ = model.ParseAssignmentParts(statement.Text, syntaxPolicy)
		}
		var calls []expressionCallSyntax
		for _, span := range evaluatedOperandSpansWithAssignment(statement, policy, policyKnown, debug, syntaxPolicy, assignment) {
			calls = append(calls, expressionCallsWithPolicy(statement.Text[span.start:span.end], span.start, "", false, syntaxPolicy)...)
			calls = appendUniqueExpressionCalls(calls, formattedStringExpressionCallsWithPolicy(statement.Text[:span.end], syntaxPolicy))
		}
		return calls
	}
	if policy.Mode == model.ExpressionEvaluationEagerPrefix {
		return topLevelExpressionCalls(statement.Operands, int(operandStart(statement)))
	}
	if !rawTextCommand(statement.Command) {
		calls := expressionCallsWithPolicy(statement.Text, 0, "", true, syntaxPolicy)
		end := -1
		if staticCallCommand(statement.Command) && statement.Target != "" {
			_, base := trimCallTarget(statement)
			end = base + len(statement.Target)
		} else if operation, _ := formOperation(statement.Command); operation != model.FormOperationNone {
			if _, offset, valid := runtimelex.ParseFormTarget(statement.Operands); valid {
				end = int(operandStart(statement)) + offset
			}
		}
		if end >= 0 {
			filtered := calls[:0]
			for _, call := range calls {
				if call.start < end && call.end > end {
					continue
				}
				filtered = append(filtered, call)
			}
			calls = filtered
		}
		return appendUniqueExpressionCalls(calls, formattedStringExpressionCallsWithPolicy(statement.Text, syntaxPolicy))
	}
	base := int(operandStart(statement))
	switch policy.Mode {
	case model.ExpressionEvaluationTopLevel:
		calls := topLevelExpressionCalls(statement.Operands, base)
		formatted := formattedStringExpressionCallsWithPolicy(statement.Text, syntaxPolicy)
		for i := range formatted {
			formatted[i].formattedDeferred = true
		}
		return appendUniqueExpressionCalls(calls, formatted)
	case model.ExpressionEvaluationWhole:
		calls := expressionCallsWithPolicy(statement.Operands, base, "", false, syntaxPolicy)
		return appendUniqueExpressionCalls(calls, formattedStringExpressionCallsWithPolicy(statement.Text, syntaxPolicy))
	case model.ExpressionEvaluationFormatted:
		return formattedExpressionCallsWithPolicy(statement.Text, syntaxPolicy)
	}
	return nil
}

func appendUniqueExpressionCalls(base, extra []expressionCallSyntax) []expressionCallSyntax {
	if len(extra) == 0 {
		return base
	}
	base = append(base, extra...)
	sort.SliceStable(base, func(i, j int) bool {
		if base[i].start != base[j].start {
			return base[i].start < base[j].start
		}
		if base[i].end != base[j].end {
			return base[i].end < base[j].end
		}
		return base[i].target < base[j].target
	})
	n := 0
	for _, candidate := range base {
		if n > 0 && base[n-1].start == candidate.start && base[n-1].end == candidate.end && base[n-1].target == candidate.target {
			continue
		}
		base[n] = candidate
		n++
	}
	clear(base[n:])
	return base[:n]
}

func eagerOperandCountWithPolicy(statement model.Statement, policy model.ExpressionPolicy, syntaxPolicy model.SyntaxPolicy) int {
	count := int(policy.Eager)
	cursor := model.NewTopLevelCursor(statement.Operands)
	first, _, _, ok := cursor.Next()
	if !ok {
		return count
	}
	value, known := constantIntegerWithPolicy(first, syntaxPolicy)
	if !known {
		return count
	}
	switch statement.Command {
	case "GCLEAR":
		if value >= 0 && value <= math.MaxInt32 {
			return 2
		}
	case "CBGSETBUTTONSPRITE":
		if value >= 0 && value <= 0xffffff {
			return 6
		}
	}
	return count
}

func formattedExpressionCalls(source string) []expressionCallSyntax {
	return formattedExpressionCallsWithPolicy(source, model.DefaultSyntaxPolicy())
}

func formattedExpressionCallsWithPolicy(source string, policy model.SyntaxPolicy) []expressionCallSyntax {
	var out []expressionCallSyntax
	for _, span := range formattedExpressionSpansWithPolicy(source, policy) {
		out = append(out, expressionCallsWithPolicy(source[span.start:span.end], span.start, "", false, policy)...)
	}
	return out
}

func formattedStringExpressionCallsWithPolicy(source string, policy model.SyntaxPolicy) []expressionCallSyntax {
	var out []expressionCallSyntax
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
		if source[i:i+2] == `@"` {
			end := formattedStringEndWithPolicy(source, i, policy)
			if end < 0 {
				continue
			}
			calls := formattedFragmentCalls(source[i+2:end], i+2, policy)
			for i := range calls {
				calls[i].formattedDeferred = true
			}
			out = append(out, calls...)
			i = end
			continue
		}
		if source[i] == '"' {
			quoted = true
			continue
		}
		if source[i] == ';' {
			break
		}
		if source[i:i+2] != `\@` {
			continue
		}
		spans, end, ok := formattedSpanAtWithPolicy(source, i, policy)
		if !ok {
			continue
		}
		for _, span := range spans {
			out = append(out, expressionCallsWithPolicy(source[span.start:span.end], span.start, "", false, policy)...)
		}
		i = end
	}
	return out
}

func formattedFragmentCalls(source string, base int, policy model.SyntaxPolicy) []expressionCallSyntax {
	var out []expressionCallSyntax
	for i := 0; i < len(source); i++ {
		switch {
		case source[i] == '{':
			end := matchingDelimiter(source, i, '{', '}')
			if end < 0 {
				continue
			}
			out = append(out, expressionCallsWithPolicy(source[i+1:end], base+i+1, "", false, policy)...)
			i = end
		case source[i] == '%':
			end := nextFormPercent(source, i+1)
			if end < 0 {
				continue
			}
			out = append(out, expressionCallsWithPolicy(source[i+1:end], base+i+1, "", false, policy)...)
			i = end
		case i+1 < len(source) && source[i:i+2] == `\@`:
			spans, end, ok := formattedSpanAtWithPolicy(source, i, policy)
			if !ok {
				continue
			}
			for _, span := range spans {
				out = append(out, expressionCallsWithPolicy(source[span.start:span.end], base+span.start, "", false, policy)...)
			}
			i = end
		}
	}
	return out
}

func formattedStringExpressionSpansWithPolicy(source string, policy model.SyntaxPolicy) []expressionSpan {
	var out []expressionSpan
	for i := 0; i+1 < len(source); i++ {
		if source[i:i+2] == `@"` {
			end := formattedStringEndWithPolicy(source, i, policy)
			if end < 0 {
				continue
			}
			for _, span := range formattedEvaluatedExpressionSpansWithPolicy(source[i+2:end], policy) {
				out = append(out, expressionSpan{start: i + 2 + span.start, end: i + 2 + span.end})
			}
			i = end
			continue
		}
		if source[i:i+2] != `\@` {
			continue
		}
		spans, end, ok := formattedEvaluatedSpanAtWithPolicy(source, i, policy)
		if !ok {
			continue
		}
		out = append(out, spans...)
		i = end
	}
	return out
}

func allowFormattedFragments(command string, policy model.ExpressionPolicy, policyKnown bool) bool {
	if policyKnown && (policy.Mode == model.ExpressionEvaluationNone || policy.Mode == model.ExpressionEvaluationEagerPrefix || policy.Mode == model.ExpressionEvaluationFirst) {
		return false
	}
	return !rawTextCommand(command) || printStringExpressionCommand(command) || policy.Mode == model.ExpressionEvaluationFormatted
}

func topLevelExpressionCalls(source string, base int) []expressionCallSyntax {
	cursor := model.NewTopLevelCursor(source)
	var out []expressionCallSyntax
	for {
		_, start, end, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, expressionCalls(source[start:end], base+start, "", false)...)
	}
}

func expressionCalls(source string, base int, excludedTarget string, statementMode bool) []expressionCallSyntax {
	return expressionCallsWithPolicy(source, base, excludedTarget, statementMode, model.DefaultSyntaxPolicy())
}

func expressionCallsWithPolicy(source string, base int, excludedTarget string, statementMode bool, policy model.SyntaxPolicy) []expressionCallSyntax {
	source, _, _ = model.NormalizeSourceMarkers(source, policy)
	var out []expressionCallSyntax
	cursor := callTokenCursor{source: source, policy: policy}
	previous, hasPrevious, index := callToken{}, false, 0
	for {
		current, ok := cursor.next()
		if !ok {
			return out
		}
		if callTokenStartsCall(previous, current, hasPrevious, index, statementMode, excludedTarget) {
			if call, ok := parseExpressionCall(source, base, previous.text, current.at); ok {
				call.start = base + previous.at
				out = append(out, call)
			}
		}
		previous, hasPrevious, index = current, true, index+1
	}
}

func callTokenStartsCall(previous, current callToken, hasPrevious bool, index int, statementMode bool, excluded string) bool {
	minimum := 0
	if statementMode {
		minimum = 1
	}
	return hasPrevious && previous.kind == model.TokenWord && current.text == "(" && index > minimum &&
		previous.text != "'" && (excluded == "" || previous.text != excluded)
}

func parseExpressionCall(source string, base int, target string, open int) (expressionCallSyntax, bool) {
	end := matchingCallParen(source[open:])
	if end < 0 {
		return expressionCallSyntax{}, false
	}
	bodyStart := open + 1
	body := source[bodyStart : open+end]
	call := expressionCallSyntax{target: target, end: base + open + end + 1}
	if model.TrimSyntaxSpace(body, model.DefaultSyntaxPolicy()) != "" {
		call.arguments = callArgumentSpans(body, base+bodyStart)
	}
	if n := len(call.arguments); n > 0 {
		last := call.arguments[n-1]
		if model.TrimSyntaxSpace(source[last.start-base:last.end-base], model.DefaultSyntaxPolicy()) == "" {
			call.arguments = call.arguments[:n-1]
		}
	}
	return call, true
}

func callArgumentSpans(source string, base int) []callArgumentSpan {
	cursor := model.NewTopLevelCursor(source)
	var out []callArgumentSpan
	for {
		_, start, end, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, callArgumentSpan{start: base + start, end: base + end})
	}
}

type expressionSpan struct{ start, end int }

func formattedExpressionSpans(source string) []expressionSpan {
	return formattedExpressionSpansWithPolicy(source, model.DefaultSyntaxPolicy())
}

func formattedExpressionSpansWithPolicy(source string, policy model.SyntaxPolicy) []expressionSpan {
	return formattedExpressionSpansMode(source, policy, false)
}

func formattedExpressionSpansMode(source string, policy model.SyntaxPolicy, lexical bool) []expressionSpan {
	var out []expressionSpan
	for i := 0; i < len(source); i++ {
		if source[i] == '\\' && i+1 < len(source) && source[i+1] != '@' {
			i++
			continue
		}
		spans, end, ok := formattedSpanAtMode(source, i, policy, lexical)
		if ok {
			out = append(out, spans...)
			i = end
		}
	}
	return out
}

func formattedEvaluatedExpressionSpansWithPolicy(source string, policy model.SyntaxPolicy) []expressionSpan {
	var out []expressionSpan
	for i := 0; i < len(source); i++ {
		if source[i] == '\\' && i+1 < len(source) && source[i+1] != '@' {
			i++
			continue
		}
		spans, end, ok := formattedEvaluatedSpanAtWithPolicy(source, i, policy)
		if ok {
			out = append(out, spans...)
			i = end
		}
	}
	return out
}

func formattedEvaluatedSpanAtWithPolicy(source string, at int, policy model.SyntaxPolicy) ([]expressionSpan, int, bool) {
	if at+1 >= len(source) || source[at:at+2] != `\@` {
		return formattedSpanAtWithPolicy(source, at, policy)
	}
	end := formattedRegionEndWithPolicy(source, at, policy)
	if end < 0 {
		return nil, at, false
	}
	bodyStart := at + 2
	body := source[bodyStart:end]
	question := topLevelQuestion(body)
	if question < 0 {
		spans := formattedEvaluatedExpressionSpansWithPolicy(body, policy)
		for i := range spans {
			spans[i].start += bodyStart
			spans[i].end += bodyStart
		}
		return spans, formattedRegionClose(source, end), true
	}
	conditionSpan := expressionSpan{start: bodyStart, end: bodyStart + question}
	condition, known := constantIntegerWithPolicy(body[:question], policy)
	if !known {
		return []expressionSpan{conditionSpan}, formattedRegionClose(source, end), true
	}
	hash := topLevelHash(body[question+1:])
	if hash < 0 {
		return []expressionSpan{conditionSpan}, formattedRegionClose(source, end), true
	}
	branchStart, branchEnd := question+1, len(body)
	if condition == 0 {
		branchStart = question + 1 + hash + 1
	} else {
		branchEnd = question + 1 + hash
	}
	branchSpans := formattedEvaluatedExpressionSpansWithPolicy(body[branchStart:branchEnd], policy)
	for i := range branchSpans {
		branchSpans[i].start += bodyStart + branchStart
		branchSpans[i].end += bodyStart + branchStart
	}
	return append([]expressionSpan{conditionSpan}, branchSpans...), formattedRegionClose(source, end), true
}

func formattedSpanAt(source string, at int) ([]expressionSpan, int, bool) {
	return formattedSpanAtWithPolicy(source, at, model.DefaultSyntaxPolicy())
}

func formattedSpanAtWithPolicy(source string, at int, policy model.SyntaxPolicy) ([]expressionSpan, int, bool) {
	return formattedSpanAtMode(source, at, policy, false)
}

func formattedSpanAtMode(source string, at int, policy model.SyntaxPolicy, lexical bool) ([]expressionSpan, int, bool) {
	if source[at] == '{' || source[at] == '%' {
		var end int
		if source[at] == '{' {
			end = matchingDelimiter(source, at, '{', '}')
		} else {
			end = nextFormPercent(source, at+1)
		}
		if end < 0 {
			return nil, at, false
		}
		var spans []expressionSpan
		cursor := model.NewTopLevelCursor(source[at+1 : end])
		for range 2 {
			part, start, stop, ok := cursor.Next()
			if !ok {
				break
			}
			if model.TrimSyntaxSpace(part, policy) != "" {
				spans = append(spans, expressionSpan{at + 1 + start, at + 1 + stop})
			}
		}
		return spans, end, true
	}
	if at+1 >= len(source) || source[at:at+2] != `\@` {
		return nil, at, false
	}
	end := formattedRegionEndMode(source, at, policy, lexical)
	if end < 0 {
		return nil, at, false
	}
	bodyStart := at + 2
	body := source[bodyStart:end]
	var out []expressionSpan
	if question := topLevelQuestion(body); question >= 0 {
		out = append(out, expressionSpan{bodyStart, bodyStart + question})
	}
	for _, span := range formattedExpressionSpansMode(body, policy, lexical) {
		out = append(out, expressionSpan{bodyStart + span.start, bodyStart + span.end})
	}
	return out, formattedRegionClose(source, end), true
}

const maxFormattedDepth = 64

func formattedRegionEnd(source string, start int) int {
	return formattedRegionEndWithPolicy(source, start, model.DefaultSyntaxPolicy())
}

func formattedRegionEndWithPolicy(source string, start int, policy model.SyntaxPolicy) int {
	return formattedRegionEndMode(source, start, policy, false)
}

func formattedRegionEndMode(source string, start int, policy model.SyntaxPolicy, lexical bool) int {
	if start < 0 || start+1 >= len(source) || source[start:start+2] != `\@` {
		return -1
	}
	return formattedRegionEndDepth(source, start, 0, policy, lexical)
}

func formattedRegionEndDepth(source string, start, depth int, policy model.SyntaxPolicy, lexical bool) int {
	if depth >= maxFormattedDepth {
		return -1
	}
	nested := 0
	first := nextFormattedMarker(source, start+2)
	if first < 0 {
		return formattedShortRegionEnd(source, start, depth, policy, lexical)
	}
	for i := first; i >= 0; {
		next := nextFormattedMarker(source, i+2)
		isNested := next >= 0 && formattedConditionalStartAt(source, i, next, depth+nested+1, policy, lexical)
		if isNested {
			if depth+nested+1 >= maxFormattedDepth {
				return -1
			}
			nested++
		} else {
			if nested == 0 {
				if !formattedConditionalBodyValid(source, start, i, depth, policy, lexical) {
					return -1
				}
				return i
			}
			nested--
		}
		i = next
	}
	return formattedShortRegionEnd(source, start, depth, policy, lexical)
}

func formattedShortRegionEnd(source string, start, depth int, policy model.SyntaxPolicy, lexical bool) int {
	if depth >= maxFormattedDepth {
		return -1
	}
	depth, question := 0, false
	quoted, escaped := false, false
	for i := start + 2; i < len(source); i++ {
		if !quoted && i+1 < len(source) && source[i:i+2] == `\@` {
			end := formattedRegionEndDepth(source, i, depth+1, policy, lexical)
			if end < 0 {
				return -1
			}
			i = formattedRegionClose(source, end)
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
		depth = callDelimiterDepth(source[i], depth)
		if source[i] == '?' && depth == 0 {
			condition := model.TrimSyntaxSpace(source[start+2:i], policy)
			store := model.NewExprStore()
			if !lexical {
				if condition == "" {
					return -1
				}
				if _, ok := model.ParseExecutionExpressionWithPolicy(&store, condition, policy); !ok {
					return -1
				}
			}
			question = true
		} else if source[i] == '#' && question && depth == 0 {
			return -1
		}
	}
	return -1
}

func formattedRegionClose(source string, end int) int {
	if end >= 0 && end+1 < len(source) && source[end:end+2] == `\@` {
		return end + 1
	}
	return end
}

func nextFormattedMarker(source string, start int) int {
	return model.NextFormattedMarker(source, start)
}

func formattedConditionalStartAt(source string, start, next, depth int, policy model.SyntaxPolicy, lexical bool) bool {
	if depth >= maxFormattedDepth || next < 0 {
		return false
	}
	condition, ok := fragmentCondition(source[start+2:next], policy, lexical)
	if !ok {
		return false
	}
	if fragmentHasTopLevelHash(source[start+2:next], condition) {
		return true
	}
	branchStart := next + 2
	nested := 0
	for marker := next; marker >= 0; {
		nextMarker := nextFormattedMarker(source, marker+2)
		if nextMarker < 0 {
			return false
		}
		_, childOK := fragmentCondition(source[marker+2:nextMarker], policy, lexical)
		if childOK {
			if depth+nested+1 >= maxFormattedDepth {
				return false
			}
			nested++
		} else if nested > 0 {
			nested--
			branchStart = marker + 2
		} else if branchStart <= marker && fragmentHasTopLevelHash(source[branchStart:marker], -1) {
			return true
		} else {
			return false
		}
		marker = nextMarker
	}
	return false
}

func formattedConditionalBodyValid(source string, start, end, depth int, policy model.SyntaxPolicy, lexical bool) bool {
	if end <= start+2 {
		return false
	}
	body := source[start+2 : end]
	question, ok := fragmentCondition(body, policy, lexical)
	if !ok {
		return false
	}
	return formattedBranchValid(body[question+1:], depth, policy, lexical)
}

func formattedBranchValid(source string, depth int, policy model.SyntaxPolicy, lexical bool) bool {
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '\\':
			if i+1 >= len(source) {
				return false
			}
			if source[i+1] == '@' {
				end := formattedRegionEndDepth(source, i, depth+1, policy, lexical)
				if end < 0 {
					return false
				}
				i = formattedRegionClose(source, end)
			} else {
				i++
			}
		case '{':
			end := matchingDelimiter(source, i, '{', '}')
			if end < 0 {
				return false
			}
			i = end
		case '%':
			end := nextFormPercent(source, i+1)
			if end < 0 {
				return false
			}
			i = end
		}
	}
	return true
}

func fragmentCondition(source string, policy model.SyntaxPolicy, lexical bool) (int, bool) {
	question := topLevelDelimiter(source, '?')
	if question < 0 {
		return 0, false
	}
	if lexical {
		return question, true
	}
	condition := model.TrimSyntaxSpace(source[:question], policy)
	if condition == "" {
		return 0, false
	}
	store := model.NewExprStore()
	_, ok := model.ParseExecutionExpressionWithPolicy(&store, condition, policy)
	return question, ok
}

func fragmentHasTopLevelHash(source string, from int) bool {
	if from >= 0 {
		source = source[from+1:]
	}
	return topLevelDelimiter(source, '#') >= 0
}

func (c *callTokenCursor) next() (callToken, bool) {
	c.at = callTokenStart(c.source, c.at, c.policy)
	if c.at >= len(c.source) {
		return callToken{}, false
	}
	r, size := utf8.DecodeRuneInString(c.source[c.at:])
	if r == ';' {
		return callToken{}, false
	}
	start := c.at
	if r == '"' {
		c.at = callStringEnd(c.source, c.at+size)
		return callToken{kind: model.TokenString, text: c.source[start:c.at], at: start}, true
	}
	if callPunctuation(r) {
		c.at += size
		return callToken{kind: model.TokenPunct, text: c.source[start:c.at], at: start}, true
	}
	c.at = callWordEnd(c.source, c.at, c.policy)
	return callToken{kind: model.TokenWord, text: c.source[start:c.at], at: start}, true
}

func callTokenStart(source string, at int, policy model.SyntaxPolicy) int {
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		at += size
	}
	return at
}

func callStringEnd(source string, at int) int {
	escaped := false
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		at += size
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
	return at
}

func callWordEnd(source string, at int, policy model.SyntaxPolicy) int {
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if model.IsSyntaxSpaceWithPolicy(r, policy) || r == ';' || r == '"' || callPunctuation(r) {
			break
		}
		at += size
	}
	return at
}

func callPunctuation(r rune) bool {
	switch r {
	case '@', ':', '$', '[', ']', '(', ')', ',', '{', '}', '+', '-', '*', '/',
		'%', '!', '<', '>', '=', '&', '|', '?', '#', '^', '~':
		return true
	}
	return false
}

func matchingCallParen(source string) int {
	depth, quoted := 0, false
	for i := 0; i < len(source); i++ {
		if quoted && source[i] == '\\' && i+1 < len(source) {
			i++
			continue
		}
		if source[i] == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		switch source[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func constantIntegerWithPolicy(source string, policy model.SyntaxPolicy) (int64, bool) {
	store := model.NewExprStore()
	id, ok := model.ParseExpressionWithPolicy(&store, source, policy)
	if !ok {
		return 0, false
	}
	return evaluateInteger(&store, id)
}

func evaluateInteger(store *model.ExprStore, id model.ExprID) (int64, bool) {
	node, ok := store.Node(id)
	if !ok {
		return 0, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return int64(node.Data), true
	case model.ExprUnary:
		value, known := evaluateInteger(store, node.Left)
		if !known {
			return 0, false
		}
		return evaluateUnaryInteger(store.Symbol(node.Symbol()), value)
	case model.ExprBinary:
		left, leftOK := evaluateInteger(store, node.Left)
		right, rightOK := evaluateInteger(store, node.Right)
		if !leftOK || !rightOK {
			return 0, false
		}
		return evaluateBinaryInteger(store.Symbol(node.Symbol()), left, right)
	}
	return 0, false
}

func evaluateUnaryInteger(operator string, value int64) (int64, bool) {
	switch operator {
	case "+":
		return value, true
	case "-":
		return -value, true
	case "~":
		return ^value, true
	case "!":
		if value == 0 {
			return 1, true
		}
		return 0, true
	default:
		return 0, false
	}
}

func evaluateBinaryInteger(operator string, left, right int64) (int64, bool) {
	switch operator {
	case "+":
		return left + right, true
	case "-":
		return left - right, true
	case "*":
		return left * right, true
	case "/":
		return divideInteger(left, right)
	case "%":
		return moduloInteger(left, right)
	case "<<":
		return shiftInteger(left, right, false)
	case ">>":
		return shiftInteger(left, right, true)
	case "&":
		return left & right, true
	case "|":
		return left | right, true
	case "^":
		return left ^ right, true
	default:
		return 0, false
	}
}

func divideInteger(left, right int64) (int64, bool) {
	if right == 0 {
		return 0, false
	}
	return left / right, true
}

func moduloInteger(left, right int64) (int64, bool) {
	if right == 0 {
		return 0, false
	}
	return left % right, true
}

func shiftInteger(left, right int64, rightward bool) (int64, bool) {
	return pkvalue.Shift64(left, right, !rightward), true
}

func topLevelQuestion(source string) int {
	depth, quoted, escaped := 0, false, false
	for i := 0; i < len(source); i++ {
		if !quoted && i+1 < len(source) && source[i:i+2] == `\@` {
			if end := formattedRegionEnd(source, i); end >= 0 {
				i = formattedRegionClose(source, end)
				continue
			}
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
		depth = callDelimiterDepth(source[i], depth)
		if source[i] == '?' && depth == 0 {
			return i
		}
	}
	return -1
}

func topLevelHash(source string) int {
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '\\':
			if i+1 < len(source) && source[i+1] == '@' {
				if end := formattedRegionEnd(source, i); end >= 0 {
					i = formattedRegionClose(source, end)
					continue
				}
			}
			i++
		case '{':
			if end := matchingDelimiter(source, i, '{', '}'); end >= 0 {
				i = end
			}
		case '%':
			if end := nextFormPercent(source, i+1); end >= 0 {
				i = end
			}
		case '#':
			return i
		}
	}
	return -1
}

func callDelimiterDepth(ch byte, depth int) int {
	switch ch {
	case '(', '[', '{':
		return depth + 1
	case ')', ']', '}':
		if depth > 0 {
			return depth - 1
		}
	}
	return depth
}
