package frontend

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// Both arms are constructed, but only fields on the selected path are evaluated.
type formattedField struct {
	expressionSpan
	active model.TriState
	quoted bool
}

type formattedFields []formattedField

func (fields *formattedFields) printValueExpression(source string, base int, policy model.SyntaxPolicy) {
	fields.expressionMode(source, base, policy, 0, model.TriEnabled, true)
}

func (fields *formattedFields) expression(source string, base int, policy model.SyntaxPolicy, depth int, active model.TriState) {
	fields.expressionMode(source, base, policy, depth, active, false)
}

func (fields *formattedFields) expressionMode(source string, base int, policy model.SyntaxPolicy, depth int, active model.TriState, printValue bool) {
	if depth >= maxFormattedDepth || !strings.Contains(source, "@") {
		return
	}
	source, _, _ = model.NormalizeSourceMarkers(source, policy)
	for i := 0; i+1 < len(source); i++ {
		switch {
		case printValue && source[i] == '\'':
			i = model.PrintValueRawEnd(source, i) - 1
		case source[i] == ';':
			return
		case source[i] == '"':
			i = callStringEnd(source, i+1) - 1
		case source[i:i+2] == `@"`:
			end := formattedStringEndWithPolicy(source, i, policy)
			if end < 0 {
				return
			}
			fields.body(source[i+2:end], base+i+2, policy, depth+1, active, true)
			i = end
		case source[i:i+2] == `\@`:
			end := formattedRegionEndWithPolicy(source, i, policy)
			if end < 0 {
				return
			}
			fields.conditional(source[i+2:end], base+i+2, policy, depth+1, active, false)
			i = formattedRegionClose(source, end)
		}
	}
}

func (fields *formattedFields) body(source string, base int, policy model.SyntaxPolicy, depth int, active model.TriState, quoted bool) {
	if depth >= maxFormattedDepth {
		return
	}
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '\\':
			if i+1 >= len(source) || source[i+1] != '@' {
				i++
				continue
			}
			end := formattedRegionEndWithPolicy(source, i, policy)
			if end < 0 {
				return
			}
			fields.conditional(source[i+2:end], base+i+2, policy, depth+1, active, quoted)
			i = formattedRegionClose(source, end)
		case '{', '%':
			spans, end, ok := formattedSpanAtWithPolicy(source, i, policy)
			if !ok {
				continue
			}
			for _, span := range spans {
				fields.add(source[span.start:span.end], base+span.start, policy, depth, active, quoted)
			}
			i = end
		}
	}
}

func (fields *formattedFields) conditional(source string, base int, policy model.SyntaxPolicy, depth int, active model.TriState, quoted bool) {
	question := topLevelQuestion(source)
	if question < 0 {
		return
	}
	condition := source[:question]
	fields.add(condition, base, policy, depth, active, quoted)
	value, known := constantIntegerWithPolicy(condition, policy)
	yes, no := active, active
	switch {
	case active == model.TriDisabled:
	case !known:
		yes, no = model.TriUnknown, model.TriUnknown
	case value == 0:
		yes = model.TriDisabled
	default:
		no = model.TriDisabled
	}
	branches := source[question+1:]
	base += question + 1
	split := topLevelHash(branches)
	if split < 0 {
		fields.body(branches, base, policy, depth, yes, quoted)
		return
	}
	fields.body(branches[:split], base, policy, depth, yes, quoted)
	fields.body(branches[split+1:], base+split+1, policy, depth, no, quoted)
}

func (fields *formattedFields) add(expression string, start int, policy model.SyntaxPolicy, depth int, active model.TriState, quoted bool) {
	*fields = append(*fields, formattedField{expressionSpan{start, start + len(expression)}, active, quoted})
	fields.expression(expression, start, policy, depth, active)
}

func (fields formattedFields) spans(construction bool) []expressionSpan {
	var spans []expressionSpan
	for _, field := range fields {
		if construction || field.active == model.TriEnabled {
			spans = append(spans, field.expressionSpan)
		}
	}
	return spans
}

func (fields formattedFields) calls(source string, policy model.SyntaxPolicy) []expressionCallSyntax {
	var calls []expressionCallSyntax
	for _, field := range fields {
		nested := expressionCallsWithPolicy(source[field.start:field.end], field.start, "", false, policy)
		for i := range nested {
			nested[i].formattedDeferred = field.quoted || field.active != model.TriEnabled
			nested[i].knownSkipped = field.active == model.TriDisabled
		}
		calls = append(calls, nested...)
	}
	return calls
}
