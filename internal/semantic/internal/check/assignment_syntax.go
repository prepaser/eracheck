package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func NumericAssignmentSyntax(source string, fullSpace model.TriState) (string, string) {
	if strings.Contains(source, `@"`) || strings.Contains(source, `\@`) {
		return "", ""
	}
	var stack []rune
	quoted, escaped, forbiddenSpace := false, false, false
	mismatch := false
	for _, ch := range source {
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
		if ch == ';' {
			break
		}
		switch ch {
		case '"':
			quoted = true
		case '\u3000':
			forbiddenSpace = fullSpace == model.TriDisabled
		case '(', '[', '{':
			stack = append(stack, ch)
		case ')', ']', '}':
			if len(stack) == 0 {
				mismatch = true
				continue
			}
			open := stack[len(stack)-1]
			mismatch = mismatch || !(open == '(' && ch == ')' || open == '[' && ch == ']' || open == '{' && ch == '}')
			stack = stack[:len(stack)-1]
		}
	}
	switch {
	case quoted:
		return "ERA155", "unclosed string literal"
	case mismatch:
		return "ERA159", "mismatched closing delimiter"
	case len(stack) > 0:
		return "ERA159", "unclosed delimiter"
	case forbiddenSpace:
		return "ERA159", "full-width space is not allowed in expressions"
	default:
		return "", ""
	}
}

func (c *Checker) checkNumericAssignmentSyntax(reader model.IRReader, detail model.StatementDetail, at model.Location) {
	if c.scope.UncertainLine || !c.names.VariableKnown() {
		return
	}
	assignment, ok := reader.Assignment(detail.Assignment)
	if !ok || strings.HasPrefix(reader.Symbol(assignment.Operator), "'") {
		return
	}
	target, targetOK := reader.Operand(assignment.Target)
	value, valueOK := reader.Operand(assignment.Value)
	if !targetOK || !valueOK || value.Parsed() {
		return
	}
	name := c.names.VariableReference(reader.Symbol(operandSymbol(reader, target)))
	declaration, known := c.namedVariable(c.function, name)
	if known {
		if declaration.String {
			return
		}
	} else if c.unknownConditionalVariable(name) {
		return
	} else if spec, builtin := contracts.SystemVariable(name); !builtin || spec.Value != contracts.VariableInteger {
		return
	}
	code, message := NumericAssignmentSyntax(reader.Text(value.Text), c.loader.Runtime.SystemAllowFullSpace)
	if code != "" {
		c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
	}
}

func operandSymbol(reader model.IRReader, operand model.OperandRecord) model.SymbolID {
	if !operand.Parsed() {
		return 0
	}
	node, ok := reader.Expr(operand.Expr)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return 0
	}
	return node.Symbol()
}
