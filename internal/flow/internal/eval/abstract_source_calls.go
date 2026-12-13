package eval

import (
	"strings"

	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func expressionCallNames(source string) []string {
	var out []string
	cursor := flowir.NewSyntaxCursor(source)
	previous, hasPrevious := flowir.Token{}, false
	for {
		current, ok := cursor.Next()
		if !ok {
			break
		}
		if hasPrevious && previous.Kind == model.TokenWord && current.Text == "(" {
			out = append(out, flowir.Key(previous.Text))
		}
		previous, hasPrevious = current, true
	}
	return out
}

// formattedExpressionEffectSources follows source-constant conditional FORM
// branches when collecting calls whose effects invalidate abstract facts. The
// verifier still checks both branches for syntax; this helper only describes
// effects that can execute. Unknown conditions retain both branches.
func FormattedExpressionEffectSources(source string) []string {
	return formattedExpressionEffectSourcesDepth(source, 0)
}

func formattedExpressionEffectSourcesDepth(source string, depth int) []string {
	return formattedExpressionEffectSourcesResolved(source, depth, nil, nil)
}

func FormattedExpressionEffectSourcesResolved(source string, resolve func(string) (bool, bool), observe func(string)) []string {
	return formattedExpressionEffectSourcesResolved(source, 0, resolve, observe)
}

func formattedExpressionEffectSourcesResolved(source string, depth int, resolve func(string) (bool, bool), observe func(string)) []string {
	if depth >= 32 {
		return []string{source}
	}
	var out []string
	for i := 0; i < len(source); i++ {
		switch {
		case source[i] == '{':
			count := len(out)
			i, out = appendBracedExpression(source, i, out)
			if observe != nil && len(out) > count {
				observe(out[len(out)-1])
			}
		case source[i] == '%' && !FormModuloPercent(source, i):
			count := len(out)
			i, out = appendPercentExpression(source, i, out)
			if observe != nil && len(out) > count {
				observe(out[len(out)-1])
			}
		case i+1 < len(source) && source[i:i+2] == `\@`:
			i, out = appendFormattedExpressionEffects(source, i, out, depth, resolve, observe)
		}
	}
	return out
}

func appendFormattedExpressionEffects(source string, start int, out []string, depth int, resolve func(string) (bool, bool), observe func(string)) (int, []string) {
	end := formattedRegionEnd(source, start)
	if end < 0 {
		return start, out
	}
	body := source[start+2 : end]
	question := topLevelQuestion(body)
	if question < 0 {
		out = append(out, formattedExpressionEffectSourcesResolved(body, depth+1, resolve, observe)...)
		return end + 1, out
	}
	condition := body[:question]
	out = append(out, condition)
	if observe != nil {
		observe(condition)
	}
	branches := body[question+1:]
	if sharp := topLevelDelimiter(branches, '#'); sharp >= 0 {
		left, right := branches[:sharp], branches[sharp+1:]
		var value int
		var known bool
		if resolve == nil {
			value, known = evalConstCondition(strings.TrimSpace(condition), nil)
		} else if truth, ok := resolve(condition); ok {
			known = true
			if truth {
				value = 1
			}
		}
		if known {
			if value != 0 {
				out = append(out, formattedExpressionEffectSourcesResolved(left, depth+1, resolve, observe)...)
			} else {
				out = append(out, formattedExpressionEffectSourcesResolved(right, depth+1, resolve, observe)...)
			}
		} else {
			out = append(out, formattedExpressionEffectSourcesResolved(left, depth+1, resolve, observe)...)
			out = append(out, formattedExpressionEffectSourcesResolved(right, depth+1, resolve, observe)...)
		}
		return end + 1, out
	}
	out = append(out, formattedExpressionEffectSourcesResolved(branches, depth+1, resolve, observe)...)
	return end + 1, out
}

func formattedRegionEnd(source string, start int) int {
	return formattedRegionEndDepth(source, start, 0)
}

func formattedRegionEndDepth(source string, start, depth int) int {
	if depth >= 32 {
		return -1
	}
	if start < 0 || start+1 >= len(source) || source[start:start+2] != `\@` {
		return -1
	}
	nested := 0
	for i := start + 2; i+1 < len(source); i++ {
		if source[i:i+2] != `\@` {
			continue
		}
		if formattedConditionalStartDepth(source, i, depth+1) {
			nested++
			i++
			continue
		}
		if nested == 0 {
			return i
		}
		nested--
		i++
	}
	return -1
}

func formattedConditionalStartDepth(source string, start, depth int) bool {
	if depth >= 32 {
		return false
	}
	if start < 0 || start+1 >= len(source) || source[start:start+2] != `\@` {
		return false
	}
	end := strings.Index(source[start+2:], `\@`)
	if end < 0 {
		return false
	}
	body := source[start+2 : start+2+end]
	if strings.HasPrefix(strings.TrimSpace(body), "#") {
		return false
	}
	question := topLevelQuestion(body)
	return question >= 0 && topLevelDelimiterDepth(body[question+1:], '#', depth+1) >= 0
}

func topLevelDelimiter(source string, delimiter byte) int {
	return topLevelDelimiterDepth(source, delimiter, 0)
}

func topLevelDelimiterDepth(source string, delimiter byte, nest int) int {
	if nest >= 32 {
		return -1
	}
	depth := 0
	quoted, escaped := false, false
	for i := 0; i < len(source); i++ {
		if i+1 < len(source) && source[i:i+2] == `\@` && formattedConditionalStartDepth(source, i, nest+1) {
			if end := formattedRegionEndDepth(source, i, nest+1); end >= 0 {
				i = end + 1
				continue
			}
		}
		if quoted {
			quoted, escaped = quotedCharacter(source[i], escaped)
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

func appendBracedExpression(source string, start int, out []string) (int, []string) {
	end := matchingDelimiter(source, start, '{', '}')
	if end < 0 {
		return start, out
	}
	return end, append(out, source[start+1:end])
}

func appendPercentExpression(source string, start int, out []string) (int, []string) {
	end := nextFormPercent(source, start+1)
	if end < 0 {
		return start, out
	}
	return end, append(out, source[start+1:end])
}

func matchingDelimiter(source string, start int, open, close byte) int {
	depth := 0
	quoted := false
	escaped := false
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

func nextFormPercent(source string, start int) int {
	quoted := false
	escaped := false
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
		if source[i] == '"' {
			quoted = true
			continue
		}
		if source[i] == '%' && !FormModuloPercent(source, i) {
			return i
		}
	}
	return -1
}

func topLevelQuestion(source string) int {
	depth := 0
	quoted := false
	escaped := false
	for i := 0; i < len(source); i++ {
		if quoted {
			quoted, escaped = quotedCharacter(source[i], escaped)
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
		case '?':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func quotedCharacter(char byte, escaped bool) (bool, bool) {
	if escaped {
		return true, false
	}
	if char == '\\' {
		return true, true
	}
	return char != '"', false
}

func SelectFormattedBody(source string, resolve func(string) (bool, bool), observe func(string, bool)) (string, bool) {
	return selectFormattedBody(source, resolve, observe, 0)
}

func selectFormattedBody(source string, resolve func(string) (bool, bool), observe func(string, bool), depth int) (string, bool) {
	if depth >= 32 {
		return "", false
	}
	var out strings.Builder
	start := 0
	for i := 0; i < len(source); i++ {
		if source[i] == '{' {
			end := matchingDelimiter(source, i, '{', '}')
			if end < 0 {
				return "", false
			}
			if observe != nil {
				observe(source[i+1:end], true)
			}
			i = end
			continue
		}
		if source[i] == '%' && !FormModuloPercent(source, i) {
			end := nextFormPercent(source, i+1)
			if end < 0 {
				return "", false
			}
			if observe != nil {
				observe(source[i+1:end], false)
			}
			i = end
			continue
		}
		if source[i] != '\\' || i+1 >= len(source) {
			continue
		}
		if source[i+1] != '@' {
			i++
			continue
		}
		end := formattedRegionEnd(source, i)
		if end < 0 {
			return "", false
		}
		body := source[i+2 : end]
		question := topLevelQuestion(body)
		if question < 0 {
			return "", false
		}
		sharp := topLevelDelimiter(body[question+1:], '#')
		if sharp < 0 {
			return "", false
		}
		sharp += question + 1
		truth, ok := resolve(body[:question])
		if !ok {
			out.WriteString(source[start:i])
			return out.String(), false
		}
		branch := body[sharp+1:]
		if truth {
			branch = body[question+1 : sharp]
		}
		selected, ok := selectFormattedBody(branch, resolve, observe, depth+1)
		if !ok {
			out.WriteString(source[start:i])
			out.WriteString(selected)
			return out.String(), false
		}
		out.WriteString(source[start:i])
		out.WriteString(selected)
		i = end + 1
		start = i + 1
	}
	out.WriteString(source[start:])
	return out.String(), true
}
