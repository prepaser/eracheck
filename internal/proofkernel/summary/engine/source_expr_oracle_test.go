package engine

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSourceExpressionUsesRuntimeWhitespace(t *testing.T) {
	if command, _ := sourceCommandWithPolicy("IF\u00a01 / 0", defaultSyntaxPolicy()); command == "IF" {
		t.Fatal("non-runtime whitespace was accepted as a command boundary")
	}
	if _, ok := parseSourceExpression("1\u3000/\u30000"); !ok {
		t.Fatal("enabled full-width whitespace was rejected")
	}
	if ok := withSourceExpressionNamePolicy("1\u3000/\u30000", defaultNamePolicy(), policy.SyntaxPolicy{Configured: true}, func(expression summaryExprRef) bool {
		return expression.valid()
	}); ok {
		t.Fatal("disabled full-width whitespace was accepted")
	}
}

func TestSourceDeclarationsDoNotTrimNonRuntimeWhitespace(t *testing.T) {
	if _, ok := sourceForHeader("\u00a0FOR I,0,1"); ok {
		t.Fatal("FOR header with non-runtime leading whitespace was accepted")
	}
	if name, _, ok, _ := proofsource.ArrayDeclarationWithEvidenceType("\u00a0#DIM VALUES, 2", nil); ok || name != "" {
		t.Fatal("array declaration with non-runtime leading whitespace was accepted")
	}
}

type sourceExpr struct {
	kind               sourceExprKind
	symbol             string
	value              int
	left, right, third *sourceExpr
	args               []*sourceExpr
}

func parseSourceExpression(source string) (*sourceExpr, bool) {
	p := sourceExprParser{tokens: newSourceTokenCursor(source)}
	expression, ok := p.conditional()
	return expression, ok && p.tokens.done()
}

type sourceExprParser struct{ tokens sourceTokenCursor }

func (p *sourceExprParser) conditional() (*sourceExpr, bool) {
	condition, ok := p.logical()
	for p.tokens.take("?") {
		whenTrue, trueOK := p.logical()
		if !p.tokens.take("#") {
			return nil, false
		}
		whenFalse, falseOK := p.logical()
		condition = &sourceExpr{kind: sourceConditional, left: condition, right: whenTrue, third: whenFalse}
		ok = ok && trueOK && falseOK
	}
	return condition, ok
}

func (p *sourceExprParser) logical() (*sourceExpr, bool) {
	return p.binary(p.bitwise, "&&", "||", "^^", "!&", "!|")
}

func (p *sourceExprParser) bitwise() (*sourceExpr, bool) {
	return p.binary(p.equality, "&", "|", "^")
}

func (p *sourceExprParser) equality() (*sourceExpr, bool) {
	return p.binary(p.relational, "==", "!=", "<>")
}

func (p *sourceExprParser) relational() (*sourceExpr, bool) {
	return p.binary(p.shift, "<", "<=", ">", ">=")
}

func (p *sourceExprParser) shift() (*sourceExpr, bool) {
	return p.binary(p.add, "<<", ">>")
}

func (p *sourceExprParser) add() (*sourceExpr, bool) {
	return p.binary(p.multiply, "+", "-")
}

func (p *sourceExprParser) multiply() (*sourceExpr, bool) {
	return p.binary(p.unary, "*", "/", "%")
}

func (p *sourceExprParser) unary() (*sourceExpr, bool) { return p.unaryMode(true) }

func (p *sourceExprParser) unaryMode(allowArray bool) (*sourceExpr, bool) {
	if expression, ok, found := p.unaryOperator(allowArray); found {
		return expression, ok
	}
	if p.tokens.take("(") {
		expression, ok := p.conditional()
		if !p.tokens.take(")") {
			return nil, false
		}
		return p.postfix(expression, ok)
	}
	token, ok := p.tokens.pop()
	if !ok || token == "\x00" {
		return nil, false
	}
	if expression, ok, literal := sourceExprLiteral(token); literal {
		return p.postfix(expression, ok)
	}
	if !p.tokens.take("(") {
		expression, parsed := p.unaryIdentifier(token, allowArray)
		return p.postfix(expression, parsed)
	}
	return p.unaryCall(token)
}
func (p *sourceExprParser) unaryOperator(allowArray bool) (*sourceExpr, bool, bool) {
	for _, operator := range []string{"++", "--", "!", "-", "+", "~"} {
		if p.tokens.take(operator) {
			switch next, _ := p.tokens.peek(); next {
			case "++", "--", "!", "-", "+", "~":
				return nil, false, true
			}
			expression, ok := p.unaryMode(allowArray)
			if (operator == "++" || operator == "--") && !sourceExprIncrementTarget(expression) {
				return nil, false, true
			}
			return &sourceExpr{kind: sourceUnary, symbol: operator, left: expression}, ok, true
		}
	}
	return nil, false, false
}

func (p *sourceExprParser) postfix(expression *sourceExpr, ok bool) (*sourceExpr, bool) {
	token, exists := p.tokens.peek()
	if !exists || token != "++" && token != "--" {
		return expression, ok
	}
	if !sourceExprIncrementTarget(expression) {
		return expression, ok
	}
	p.tokens.pop()
	return &sourceExpr{kind: sourceUnary, symbol: token + "post", left: expression}, ok
}

func sourceExprIncrementTarget(expression *sourceExpr) bool {
	return expression != nil && (expression.kind == sourceIdentifier || expression.kind == sourceArray)
}
func sourceExprLiteral(token string) (*sourceExpr, bool, bool) {
	if value, ok := parseSourceInteger(token); ok {
		return &sourceExpr{kind: sourceInteger, value: value}, true, true
	}
	if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
		return &sourceExpr{kind: sourceString, symbol: decodeSourceString(token[1 : len(token)-1])}, true, true
	}
	if token == `@""` {
		return &sourceExpr{kind: sourceString}, true, true
	}
	return nil, false, false
}
func (p *sourceExprParser) unaryIdentifier(token string, allowArray bool) (*sourceExpr, bool) {
	if !allowArray || !p.tokens.take(":") {
		return &sourceExpr{kind: sourceIdentifier, symbol: token}, true
	}
	return p.unaryArray(token)
}
func (p *sourceExprParser) unaryArray(token string) (*sourceExpr, bool) {
	var args []*sourceExpr
	for {
		index, ok := p.unaryMode(false)
		if !ok {
			return nil, false
		}
		args = append(args, index)
		if !p.tokens.take(":") {
			return &sourceExpr{kind: sourceArray, symbol: token, args: args}, true
		}
	}
}
func (p *sourceExprParser) unaryCall(token string) (*sourceExpr, bool) {
	var args []*sourceExpr
	if p.tokens.take(")") {
		return &sourceExpr{kind: sourceCall, symbol: token}, true
	}
	for {
		argument, ok := p.conditional()
		if !ok {
			return nil, false
		}
		args = append(args, argument)
		if p.tokens.take(")") {
			return &sourceExpr{kind: sourceCall, symbol: token, args: args}, true
		}
		if !p.tokens.take(",") {
			return nil, false
		}
	}
}

func (p *sourceExprParser) binary(
	next func() (*sourceExpr, bool),
	operators ...string,
) (*sourceExpr, bool) {
	left, ok := next()
	for {
		operator, exists := p.tokens.peek()
		if !exists || !sourceOperator(operators, operator) {
			return left, ok
		}
		p.tokens.pop()
		right, rightOK := next()
		left = &sourceExpr{kind: sourceBinary, symbol: operator, left: left, right: right}
		ok = ok && rightOK
	}
}

func evalSourceConstant(expression *sourceExpr) (value2.Value, bool) {
	if expression == nil {
		return Unknown(), false
	}
	switch expression.kind {
	case sourceInteger:
		return Constant(expression.value), true
	case sourceString:
		return String(expression.symbol), true
	case sourceUnary:
		value, ok := evalSourceConstant(expression.left)
		return unary(expression.symbol, value), ok
	case sourceBinary:
		return evalSourceBinary(expression)
	case sourceConditional:
		return evalSourceConditional(expression)
	default:
		return Unknown(), false
	}
}

func evalSourceBinary(expression *sourceExpr) (value2.Value, bool) {
	left, ok := evalSourceConstant(expression.left)
	if !ok {
		return Unknown(), false
	}
	if value, short := pksyntax.ShortCircuit(expression.symbol, left); short {
		return value, true
	}
	right, ok := evalSourceConstant(expression.right)
	if !ok {
		return Unknown(), false
	}
	return binary(expression.symbol, left, right), true
}
func evalSourceConditional(expression *sourceExpr) (value2.Value, bool) {
	condition, ok := evalSourceConstant(expression.left)
	if !ok || !condition.Constant() {
		return Unknown(), false
	}
	if condition.Min != 0 {
		return evalSourceConstant(expression.right)
	}
	return evalSourceConstant(expression.third)
}
