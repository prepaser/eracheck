package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

const legacyExpressionTokenLimit = 1024

func parseLegacyExpr(source string) (Expr, bool) {
	if strings.IndexByte(source, 0) >= 0 {
		return nil, false
	}
	p := legacyExpressionParser{tokens: model.NewExpressionTokenCursor(source)}
	x, ok := p.conditional()
	return x, ok && p.tokens.Done()
}

func legacyComparableExpression(source string) bool {
	if len(source) > 4096 || model.HasAdjacentUnaryOperators(source, model.DefaultSyntaxPolicy()) {
		return false
	}
	cursor := model.NewExpressionTokenCursor(source)
	for count := 0; ; count++ {
		if count >= legacyExpressionTokenLimit {
			return false
		}
		token, ok := cursor.Pop()
		if !ok {
			return true
		}
		switch {
		case token == "\x00":
			return false
		case token == "++", token == "--":
			return false
		case strings.HasPrefix(token, `@"`):
			return false
		}
	}
}

type legacyExpressionParser struct{ tokens model.ExpressionTokenCursor }

func (p *legacyExpressionParser) conditional() (Expr, bool) {
	condition, ok := p.logical()
	for p.take("?") {
		whenTrue, trueOK := p.logical()
		if !p.take("#") {
			return nil, false
		}
		whenFalse, falseOK := p.logical()
		condition = ConditionalExpr{Condition: condition, WhenTrue: whenTrue, WhenFalse: whenFalse}
		ok = ok && trueOK && falseOK
	}
	return condition, ok
}

func (p *legacyExpressionParser) logical() (Expr, bool) {
	return p.binary(p.bitwise, "&&", "||", "^^", "!&", "!|")
}
func (p *legacyExpressionParser) bitwise() (Expr, bool) {
	return p.binary(p.equality, "&", "|", "^")
}
func (p *legacyExpressionParser) equality() (Expr, bool) {
	return p.binary(p.relational, "==", "!=")
}
func (p *legacyExpressionParser) relational() (Expr, bool) {
	return p.binary(p.shift, "<", "<=", ">", ">=")
}
func (p *legacyExpressionParser) shift() (Expr, bool) {
	return p.binary(p.add, "<<", ">>")
}
func (p *legacyExpressionParser) add() (Expr, bool) {
	return p.binary(p.multiply, "+", "-")
}
func (p *legacyExpressionParser) multiply() (Expr, bool) {
	return p.binary(p.unary, "*", "/", "%")
}
func (p *legacyExpressionParser) unary() (Expr, bool) { return p.unaryMode(true) }

func (p *legacyExpressionParser) unaryMode(allowArray bool) (Expr, bool) {
	for _, op := range []string{"!", "-", "+", "~"} {
		if p.take(op) {
			x, ok := p.unaryMode(allowArray)
			return UnaryExpr{Op: op, X: x}, ok
		}
	}
	if p.take("(") {
		x, ok := p.conditional()
		return x, ok && p.take(")")
	}
	return p.primary(allowArray)
}

func (p *legacyExpressionParser) primary(allowArray bool) (Expr, bool) {
	if p.tokens.Done() {
		return nil, false
	}
	token, _ := p.tokens.Pop()
	if token == "\x00" || legacyInvalidPrimaryToken(token) {
		return nil, false
	}
	if model.IsNativeInvalidNumericLiteral(token) {
		return nil, false
	}
	if value, ok := model.ParseIntLiteral(token); ok {
		return IntExpr(value), true
	}
	if legacyDecimalIntegerToken(token) {
		return nil, false
	}
	if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
		return StringExpr(model.DecodeStringLiteral(token[1 : len(token)-1])), true
	}
	if p.take("(") {
		if strings.ContainsRune(token, '@') {
			return nil, false
		}
		return p.call(token)
	}
	return p.name(token, allowArray)
}

func legacyInvalidPrimaryToken(token string) bool {
	switch token {
	case ")", "]", "}", ",", ":", "=", "*", "/", "%", "&", "|", "^", "<", ">", "<=", ">=", "==", "!=", "&&", "||", "^^", "!&", "!|", "<<", ">>", "?", "#":
		return true
	default:
		return false
	}
}

func legacyDecimalIntegerToken(token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}

func (p *legacyExpressionParser) name(token string, allowArray bool) (Expr, bool) {
	if !allowArray || !p.take(":") {
		return NameExpr(token), true
	}
	var indices []Expr
	for {
		index, ok := p.unaryMode(false)
		if !ok {
			return nil, false
		}
		indices = append(indices, index)
		if !p.take(":") {
			return ArrayExpr{Name: token, Indices: indices}, true
		}
	}
}

func (p *legacyExpressionParser) call(token string) (Expr, bool) {
	var args []Expr
	if p.take(")") {
		return CallExpr{Name: token}, true
	}
	for {
		arg, ok := p.conditional()
		if !ok {
			return nil, false
		}
		args = append(args, arg)
		if p.take(")") {
			return CallExpr{Name: token, Args: args}, true
		}
		if !p.take(",") {
			return nil, false
		}
	}
}

func (p *legacyExpressionParser) binary(next func() (Expr, bool), operators ...string) (Expr, bool) {
	left, ok := next()
	for {
		op, exists := p.tokens.Peek()
		if !exists || !slicesContains(operators, op) {
			break
		}
		p.tokens.Pop()
		right, rightOK := next()
		left, ok = BinaryExpr{Op: op, Left: left, Right: right}, ok && rightOK
	}
	return left, ok
}

func slicesContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (p *legacyExpressionParser) take(token string) bool { return p.tokens.Take(token) }
