package frontend

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

type MacroExpansionContext struct {
	assignment             *lineAssignment
	tokenCache             map[string][]macroAtom
	Statement              model.Statement
	Policy                 model.ExpressionPolicy
	PolicyKnown            bool
	Debug                  bool
	OrdinalIgnoreCase      bool
	CommonFold             bool
	ExpandDeclarationNames bool
	SyntaxPolicy           model.SyntaxPolicy
	SyntaxPolicyKnown      bool
	StringAssignment       bool
}

func ExpandStatementMacros(line string, macros map[string]string, context MacroExpansionContext) (string, bool, bool) {
	if len(macros) == 0 || context.Policy.DebugOnly && !context.Debug {
		return line, false, false
	}
	statement := context.Statement
	policy := context.SyntaxPolicy
	if !context.SyntaxPolicyKnown && policy == (model.SyntaxPolicy{}) {
		policy = model.DefaultSyntaxPolicy()
	}
	if statement.Kind == model.StatementDirective {
		return expandDirectiveMacros(line, statement, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.ExpandDeclarationNames, context.tokenCache)
	}
	if statement.Kind == model.StatementFunction {
		if context.ExpandDeclarationNames {
			return expandFunctionHeaderMacros(line, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.tokenCache)
		}
		return expandFunctionArgumentMacros(line, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.tokenCache)
	}
	if statement.Kind == model.StatementLabel {
		if context.ExpandDeclarationNames {
			return expandAllMacrosWithOptions(line, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.tokenCache)
		}
		return line, false, false
	}
	if rawStringCommand(statement.Command) {
		return line, false, false
	}
	if context.PolicyKnown && context.Policy.Mode == model.ExpressionEvaluationFirst && statement.Command == "TIMES" {
		return expandMacroSpansWithOptions(line, rawExpressionMacroSpans(statement, context.Policy, policy), macros, policy, context.OrdinalIgnoreCase, context.CommonFold, false, context.tokenCache)
	}
	var local lineAssignment
	if context.assignment == nil {
		context.assignment = &local
	}
	assignment := context.assignment.scan(line, policy)
	if assignment.Operator == "=" && (context.StringAssignment || systemStringAssignment(line[:assignment.Start])) {
		var fields formattedFields
		fields.body(line[assignment.Equal+1:], assignment.Equal+1, policy, 0, model.TriEnabled, false)
		spans := append([]expressionSpan{{start: 0, end: assignment.Start}}, fields.spans(true)...)
		return expandMacroSpans(line, spans, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, false, true, context.tokenCache)
	}
	if equal := assignment.Equal; assignment.Operator != "" && strings.HasPrefix(strings.TrimSpace(line[equal+1:]), `\@`) {
		spans := formattedExpressionSpans(line[equal+1:])
		for index := range spans {
			spans[index].start += equal + 1
			spans[index].end += equal + 1
		}
		return expandMacroSpans(line, append(spans, expressionSpan{start: 0, end: equal}), macros, policy, context.OrdinalIgnoreCase, context.CommonFold, false, true, context.tokenCache)
	}
	if rawTextCommand(statement.Command) {
		preserveSingleQuote := rawPrintSingleQuoteCommand(statement.Command)
		if context.PolicyKnown {
			if spans := rawExpressionMacroSpans(statement, context.Policy, policy); len(spans) != 0 {
				formatted := context.Policy.Mode == model.ExpressionEvaluationFormatted
				if !formatted {
					if parts := formattedArgumentMacroSpans(line, policy); len(parts) != 0 {
						spans = intersectMacroSpans(spans, parts)
						formatted = true
					}
				}
				return expandMacroSpans(line, spans, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, preserveSingleQuote, formatted, context.tokenCache)
			}
			return line, false, false
		}
		if !rawFormStringCommand(statement.Command) {
			return line, false, false
		}
		return expandMacroSpans(line, formattedExpressionSpans(line), macros, policy, context.OrdinalIgnoreCase, context.CommonFold, preserveSingleQuote, true, context.tokenCache)
	}
	if assignment.Operator != "" && assignment.Operator != "'=" {
		spans := formattedLiteralMacroSpans(line, 0, policy)
		if len(spans) == 0 {
			return expandMacrosWithOptions(line, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.tokenCache)
		}
		return expandMacroSpans(line, spans, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, false, true, context.tokenCache)
	}
	if spans := formattedArgumentMacroSpans(line, policy); len(spans) != 0 {
		return expandMacroSpans(line, spans, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, false, true, context.tokenCache)
	}
	return expandMacrosWithOptions(line, macros, policy, context.OrdinalIgnoreCase, context.CommonFold, context.tokenCache)
}

func systemStringAssignment(target string) bool {
	target = strings.TrimSpace(target)
	name, _, _ := strings.Cut(target, ":")
	name, _, _ = strings.Cut(name, "@")
	spec, ok := contracts.SystemVariable(strings.ToUpper(strings.TrimSpace(name)))
	return ok && spec.Value == contracts.VariableString
}

func intersectMacroSpans(selected, parts []expressionSpan) []expressionSpan {
	var result []expressionSpan
	for i, j := 0, 0; i < len(selected) && j < len(parts); {
		span, part := selected[i], parts[j]
		start, end := max(span.start, part.start), min(span.end, part.end)
		if start < end {
			result = append(result, expressionSpan{start: start, end: end})
		}
		if span.end <= part.end {
			i++
		} else {
			j++
		}
	}
	return result
}

func rawStringCommand(command string) bool {
	switch strings.ToUpper(command) {
	case "ALIGNMENT", "BEGIN", "CALLEVENT", "FORCE_BEGIN", "SETBGCOLORBYNAME", "SETCOLORBYNAME":
		return true
	default:
		return false
	}
}

func rawExpressionMacroSpans(statement model.Statement, expressionPolicy model.ExpressionPolicy, syntaxPolicy model.SyntaxPolicy) []expressionSpan {
	base := int(operandStart(statement))
	switch expressionPolicy.Mode {
	case model.ExpressionEvaluationTopLevel, model.ExpressionEvaluationFirst:
		count := -1
		if expressionPolicy.Mode == model.ExpressionEvaluationFirst {
			count = 1
		}
		operands := topLevelOperandSpans(statement.Operands, base, count)
		spans := make([]expressionSpan, len(operands))
		for i, operand := range operands {
			spans[i] = expressionSpan(operand)
		}
		return spans
	case model.ExpressionEvaluationWhole:
		if model.TrimSyntaxSpace(statement.Operands, syntaxPolicy) == "" {
			return nil
		}
		return []expressionSpan{{start: base, end: base + len(statement.Operands)}}
	case model.ExpressionEvaluationFormatted:
		return formattedExpressionSpans(statement.Text)
	default:
		return nil
	}
}

func rawPrintSingleQuoteCommand(command string) bool {
	return strings.HasPrefix(command, "PRINTV") || strings.HasPrefix(command, "PRINTFORMS") ||
		command == "PRINTS" || command == "PRINTSL" || command == "PRINTSW"
}

func formattedArgumentMacroSpans(source string, policy model.SyntaxPolicy) []expressionSpan {
	return formattedLiteralMacroSpans(source, macroCommandSpan(source, policy), policy)
}

func formattedLiteralMacroSpans(source string, start int, policy model.SyntaxPolicy) []expressionSpan {
	scan, _, _ := model.NormalizeSourceMarkers(source, policy)
	var spans []expressionSpan
	quoted, escaped, formatted := false, false, false
	for i := start; i < len(scan); i++ {
		if quoted {
			quoted, escaped = consumeMacroQuote(scan[i], quoted, escaped)
			continue
		}
		if scan[i] == ';' {
			break
		}
		if scan[i] == '"' {
			quoted = true
			continue
		}
		if scan[i] != '@' || i+1 >= len(scan) || scan[i+1] != '"' {
			continue
		}
		end := formattedStringEnd(scan, i)
		if end < 0 {
			break
		}
		formatted = true
		spans = append(spans, expressionSpan{start: start, end: i})
		for _, span := range formattedExpressionSpans(source[i+2 : end]) {
			spans = append(spans, expressionSpan{start: i + 2 + span.start, end: i + 2 + span.end})
		}
		start, i = end+1, end
	}
	if !formatted {
		return nil
	}
	return append(spans, expressionSpan{start: start, end: len(source)})
}

func expandDirectiveMacros(line string, statement model.Statement, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold, expandDeclarationNames bool, cache map[string][]macroAtom) (string, bool, bool) {
	switch statement.Command {
	case "#DIM", "#DIMS":
		if expandDeclarationNames {
			base := int(operandStart(statement))
			return expandMacroSpansWithOptions(line, []expressionSpan{{start: base, end: base + len(statement.Operands)}}, macros, policy, ordinalIgnoreCase, commonFold, false, cache)
		}
		base := int(operandStart(statement))
		if comma := topLevelDelimiter(statement.Operands, ','); comma >= 0 {
			return expandMacroSpansWithOptions(line, []expressionSpan{{start: base + comma + 1, end: base + len(statement.Operands)}}, macros, policy, ordinalIgnoreCase, commonFold, false, cache)
		}
		if equal := assignmentEqual(statement.Operands); equal >= 0 {
			return expandMacroSpansWithOptions(line, []expressionSpan{{start: base + equal + 1, end: base + len(statement.Operands)}}, macros, policy, ordinalIgnoreCase, commonFold, false, cache)
		}
	case "#LOCALSIZE", "#LOCALSSIZE":
		base := int(operandStart(statement))
		return expandMacroSpansWithOptions(line, []expressionSpan{{start: base, end: base + len(statement.Operands)}}, macros, policy, ordinalIgnoreCase, commonFold, false, cache)
	}
	return line, false, false
}

func expandFunctionArgumentMacros(line string, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool, cache map[string][]macroAtom) (string, bool, bool) {
	spans := functionArgumentSpans(line, policy)
	if len(spans) == 0 {
		return line, false, false
	}
	return expandMacroSpansWithOptions(line, spans, macros, policy, ordinalIgnoreCase, commonFold, false, cache)
}

func expandFunctionHeaderMacros(line string, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool, cache map[string][]macroAtom) (string, bool, bool) {
	return expandAllMacrosWithOptions(line, macros, policy, ordinalIgnoreCase, commonFold, cache)
}

func expandAllMacrosWithOptions(line string, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool, cache map[string][]macroAtom) (string, bool, bool) {
	if len(macros) == 0 {
		return line, false, false
	}
	result, cyclic, changed, _ := expandMacroTextCountWithOptions(line, macros, policy, false, maxMacroExpansions, ordinalIgnoreCase, commonFold, false, cache)
	return result, cyclic, changed
}

func functionArgumentSpans(source string, policy model.SyntaxPolicy) []expressionSpan {
	start := functionArgumentStart(source, policy)
	if start < 0 {
		return nil
	}
	bodyStart, bodyEnd := start+1, len(source)
	if source[start] == '(' {
		if end := matchingCallParen(source[start:]); end >= 0 {
			bodyEnd = start + end
		}
	}
	var spans []expressionSpan
	partStart := bodyStart
	for partStart <= bodyEnd {
		next := bodyEnd
		if comma := topLevelDelimiter(source[partStart:bodyEnd], ','); comma >= 0 {
			next = partStart + comma
		}
		part := source[partStart:next]
		expressionEnd := next
		if equal := assignmentEqual(part); equal >= 0 {
			spans = append(spans, expressionSpan{start: partStart + equal + 1, end: next})
			expressionEnd = partStart + equal
		}
		if colon := topLevelDelimiter(source[partStart:expressionEnd], ':'); colon >= 0 {
			spans = append(spans, expressionSpan{start: partStart + colon + 1, end: expressionEnd})
		}
		if next == bodyEnd {
			break
		}
		partStart = next + 1
	}
	return spans
}

func functionArgumentStart(source string, policy model.SyntaxPolicy) int {
	start := 0
	for start < len(source) {
		r, size := utf8.DecodeRuneInString(source[start:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		start += size
	}
	if start >= len(source) || source[start] != '@' {
		return -1
	}
	depth, quoted, escaped := 0, false, false
	for i := start + 1; i < len(source); i++ {
		ch := source[i]
		if quoted {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				quoted = false
			}
			continue
		}
		switch ch {
		case '"':
			quoted = true
		case ';':
			return -1
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '(', ',':
			if depth == 0 {
				if ch == ',' {
					return i + 1
				}
				return i
			}
		}
	}
	return -1
}
func topLevelDelimiter(source string, want byte) int {
	depth, quoted, escaped := 0, false, false
	for i := 0; i < len(source); i++ {
		ch := source[i]
		if quoted {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				quoted = false
			}
			continue
		}
		switch ch {
		case '"':
			quoted = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if ch == want && depth == 0 {
				return i
			}
		}
	}
	return -1
}

func expandMacroSpansWithOptions(line string, spans []expressionSpan, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold, preserveSingleQuote bool, cache map[string][]macroAtom) (string, bool, bool) {
	return expandMacroSpans(line, spans, macros, policy, ordinalIgnoreCase, commonFold, preserveSingleQuote, false, cache)
}

func expandMacroSpans(line string, spans []expressionSpan, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold, preserveSingleQuote, formatted bool, cache map[string][]macroAtom) (string, bool, bool) {
	selected := make([]expressionSpan, 0, len(spans))
	for _, span := range spans {
		if span.start >= 0 && span.end > span.start && span.end <= len(line) {
			selected = append(selected, expressionSpan{start: span.start, end: span.end})
		}
	}
	if len(selected) == 0 {
		return line, false, false
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].start == selected[j].start {
			return selected[i].end > selected[j].end
		}
		return selected[i].start < selected[j].start
	})
	merged := selected[:0]
	for _, span := range selected {
		if len(merged) != 0 && span.start <= merged[len(merged)-1].end {
			if span.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = span.end
			}
			continue
		}
		merged = append(merged, span)
	}
	used, changed, previous := 0, false, 0
	var out strings.Builder
	for _, span := range merged {
		isolated := formatted && span.start > 0 && (line[span.start-1] == '{' || line[span.start-1] == '%' || span.start >= 2 && line[span.start-2:span.start] == `\@`)
		remaining := maxMacroExpansions - used
		if isolated {
			remaining = maxMacroExpansions
		}
		part, cyclic, partChanged, count := expandMacroRegion(line[span.start:span.end], macros, policy, remaining, ordinalIgnoreCase, commonFold, preserveSingleQuote, cache)
		if !isolated {
			used += count
		}
		if cyclic {
			return line, true, false
		}
		if partChanged && isolated && line[span.start-1] == '%' && nextFormPercent(part, 0) >= 0 {
			part = "(" + part + ")"
		}
		out.WriteString(line[previous:span.start])
		out.WriteString(part)
		previous = span.end
		changed = changed || partChanged
	}
	if !changed {
		return line, false, false
	}
	out.WriteString(line[previous:])
	return out.String(), false, true
}

func expandMacroRegion(line string, macros map[string]string, policy model.SyntaxPolicy, budget int, ordinalIgnoreCase, commonFold, preserveSingleQuote bool, cache map[string][]macroAtom) (string, bool, bool, int) {
	spans := formattedLiteralMacroSpans(line, 0, policy)
	if len(spans) == 0 {
		return expandMacroTextCountWithOptions(line, macros, policy, false, budget, ordinalIgnoreCase, commonFold, preserveSingleQuote, cache)
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end > spans[j].end
		}
		return spans[i].start < spans[j].start
	})
	merged := spans[:0]
	for _, span := range spans {
		if span.end <= span.start {
			continue
		}
		if len(merged) != 0 && span.start <= merged[len(merged)-1].end {
			if span.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = span.end
			}
			continue
		}
		merged = append(merged, span)
	}
	var out strings.Builder
	previous, used := 0, 0
	changed := false
	for _, span := range merged {
		isolated := span.start > 0 && (line[span.start-1] == '{' || line[span.start-1] == '%' || span.start >= 2 && line[span.start-2:span.start] == `\@`)
		remaining := budget - used
		if isolated {
			remaining = maxMacroExpansions
		}
		part, cyclic, partChanged, count := expandMacroRegion(line[span.start:span.end], macros, policy, remaining, ordinalIgnoreCase, commonFold, preserveSingleQuote, cache)
		if !isolated {
			used += count
		}
		if cyclic {
			return line, true, false, used
		}
		if partChanged && isolated && line[span.start-1] == '%' && nextFormPercent(part, 0) >= 0 {
			part = "(" + part + ")"
		}
		out.WriteString(line[previous:span.start])
		out.WriteString(part)
		previous = span.end
		changed = changed || partChanged
	}
	if !changed {
		return line, false, false, used
	}
	out.WriteString(line[previous:])
	return out.String(), false, true, used
}
