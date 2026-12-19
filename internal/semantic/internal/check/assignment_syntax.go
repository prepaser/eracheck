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

func (c *Checker) checkAssignmentSyntax(reader model.IRReader, detail model.StatementDetail, at model.Location) {
	if c.scope.UncertainLine || !c.names.VariableKnown() {
		return
	}
	assignment, ok := reader.Assignment(detail.Assignment)
	if !ok {
		return
	}
	target, targetOK := reader.Operand(assignment.Target)
	value, valueOK := reader.Operand(assignment.Value)
	if !targetOK || !valueOK {
		return
	}
	name := c.names.VariableReference(reader.Symbol(operandSymbol(reader, target)))
	if detail.AssignmentMode == model.AssignmentText {
		if c.loader.Runtime.SystemIgnoreStringSet == model.TriEnabled {
			return
		}
		for _, field := range reader.Operands(detail.Construction) {
			if field.Parsed() {
				continue
			}
			text := reader.Text(field.Text)
			if policy, certain := c.inputSyntaxPolicy(text); certain && model.InvalidAssignmentExpression(text, policy) {
				c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA159", Message: "invalid token in evaluated expression"})
				return
			}
		}
		return
	}
	if detail.AssignmentMode == model.AssignmentUncertain || c.unknownConditionalVariable(name) {
		return
	}
	targetString, known := c.variableValueType(name)
	if !known {
		return
	}
	operator := reader.Symbol(assignment.Operator)
	plan := contracts.AssignmentFor(operator)
	if _, valid := plan.RequiresString(targetString); !valid {
		return
	}
	source := reader.Text(value.Text)
	code, message := "", ""
	if !value.Parsed() {
		code, message = NumericAssignmentSyntax(source, c.loader.Runtime.SystemAllowFullSpace)
	}
	if code == "" && (!value.Parsed() || strings.Contains(source, `@"`) || strings.Contains(source, `\@`)) {
		policy, certain := c.inputSyntaxPolicy(source)
		if !certain {
			return
		}
		if !value.Parsed() {
			message = assignmentValueError(source, plan.Binary != "", policy)
		}
		if message == "" {
			invalid := !value.Parsed() && model.InvalidAssignmentExpression(source, policy)
			model.WalkFormattedStringExpressions(source, policy, func(expression string) {
				invalid = invalid || model.InvalidAssignmentExpression(expression, policy)
			})
			if invalid {
				message = "invalid token in evaluated expression"
			}
		}
		if message != "" {
			code = "ERA159"
		}
	}
	if code != "" {
		c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
	}
}

func assignmentValueError(source string, compound bool, policy model.SyntaxPolicy) string {
	values := model.NewTopLevelCursor(source)
	for {
		part, start, end, ok := values.Next()
		if !ok {
			return ""
		}
		if model.TrimSyntaxSpace(part, policy) == "" {
			if start != 0 && end == len(source) {
				return ""
			}
			return "missing assignment value"
		}
		if compound && start != 0 {
			return "compound assignment requires a single value"
		}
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
