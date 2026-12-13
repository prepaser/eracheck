package syntax

import "github.com/prepaser/eracheck/internal/proofkernel/policy"

type expressionParser struct {
	arena        *Arena
	tokens       tokenCursor
	base         uint32
	depths       []uint16
	nesting      uint16
	allowOmitted bool
}

func (p *expressionParser) appendNode(node Node, children ...ID) (ID, bool) {
	depth := uint16(1)
	for _, child := range children {
		if child == 0 {
			continue
		}
		childDepth := uint16(1)
		index := int(child) - int(p.base)
		if index >= 0 && index < len(p.depths) && p.depths[index] != 0 {
			childDepth = p.depths[index]
		}
		if childDepth >= depth {
			depth = childDepth + 1
		}
	}
	if depth > MaxExpressionDepth {
		return 0, false
	}
	id := p.arena.add(node)
	index := int(id) - int(p.base)
	if index != len(p.depths) {
		return 0, false
	}
	p.depths = append(p.depths, depth)
	return id, true
}

func (p *expressionParser) conditional() (ID, bool) {
	condition, ok := p.logical()
	for p.tokens.take("?") {
		whenTrue, trueOK := p.logical()
		if !p.tokens.take("#") {
			return 0, false
		}
		whenFalse, falseOK := p.logical()
		var addOK bool
		condition, addOK = p.appendNode(Node{Kind: Conditional, Left: condition, Right: whenTrue, Third: whenFalse}, condition, whenTrue, whenFalse)
		if !addOK {
			return 0, false
		}
		ok = ok && trueOK && falseOK
	}
	return condition, ok
}

func (p *expressionParser) logical() (ID, bool) {
	return p.binary(p.bitwise, "&&", "||", "^^", "!&", "!|")
}

func (p *expressionParser) bitwise() (ID, bool)    { return p.binary(p.equality, "&", "|", "^") }
func (p *expressionParser) equality() (ID, bool)   { return p.binary(p.relational, "==", "!=", "<>") }
func (p *expressionParser) relational() (ID, bool) { return p.binary(p.shift, "<", "<=", ">", ">=") }
func (p *expressionParser) shift() (ID, bool)      { return p.binary(p.add, "<<", ">>") }
func (p *expressionParser) add() (ID, bool)        { return p.binary(p.multiply, "+", "-") }
func (p *expressionParser) multiply() (ID, bool)   { return p.binary(p.unary, "*", "/", "%") }
func (p *expressionParser) unary() (ID, bool)      { return p.unaryMode(true, true) }

func (p *expressionParser) unaryMode(allowArray, allowPostfix bool) (ID, bool) {
	if p.nesting >= MaxExpressionDepth {
		return 0, false
	}
	p.nesting++
	defer func() { p.nesting-- }()
	if expression, ok, found := p.unaryOperator(allowArray, allowPostfix); found {
		return expression, ok
	}
	if p.tokens.take("(") {
		expression, ok := p.conditional()
		if !p.tokens.take(")") {
			return 0, false
		}
		return p.postfix(expression, ok, allowPostfix)
	}
	token, ok := p.tokens.pop()
	if !ok || token == "\x00" {
		return 0, false
	}
	if expression, ok, literal := p.unaryLiteral(token); literal {
		return p.postfix(expression, ok, allowPostfix)
	}
	if !p.tokens.take("(") {
		expression, parsed := p.unaryIdentifier(token, allowArray)
		return p.postfix(expression, parsed, allowPostfix)
	}
	return p.unaryCall(token)
}

func (p *expressionParser) unaryOperator(allowArray, allowPostfix bool) (ID, bool, bool) {
	for _, operator := range []string{"++", "--", "!", "-", "+", "~"} {
		if p.tokens.take(operator) {
			if next, _ := p.tokens.peek(); next == "++" || next == "--" || next == "!" || next == "-" || next == "+" || next == "~" {
				return 0, false, true
			}
			expression, ok := p.unaryMode(allowArray, allowPostfix && operator != "!")
			if (operator == "++" || operator == "--") && !p.incrementTarget(expression) {
				return 0, false, true
			}
			id, addOK := p.appendNode(Node{Kind: Unary, Symbol: p.arena.intern(operator), Left: expression}, expression)
			return id, ok && addOK, true
		}
	}
	return 0, false, false
}

func (p *expressionParser) postfix(expression ID, ok, allowed bool) (ID, bool) {
	token, exists := p.tokens.peek()
	if !exists || token != "++" && token != "--" {
		return expression, ok
	}
	if !p.incrementTarget(expression) {
		return expression, ok
	}
	if !allowed {
		return expression, false
	}
	p.tokens.pop()
	id, addOK := p.appendNode(Node{Kind: Unary, Symbol: p.arena.intern(token + "post"), Left: expression}, expression)
	return id, ok && addOK
}

func (p *expressionParser) incrementTarget(id ID) bool {
	ref := Ref{arena: p.arena, id: id}
	if !ref.Valid() {
		return false
	}
	node := ref.Node()
	return node.Kind == Identifier || node.Kind == Array
}

func (p *expressionParser) unaryLiteral(token string) (ID, bool, bool) {
	if integer, ok := ParseInteger(token); ok {
		id, addOK := p.appendNode(Node{Kind: Integer, Value: integer})
		return id, addOK, true
	}
	if len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' {
		id, addOK := p.appendNode(Node{Kind: String, Symbol: p.arena.intern(DecodeString(token[1 : len(token)-1]))})
		return id, addOK, true
	}
	if len(token) == 3 && token[0] == '@' && token[1] == '"' && token[2] == '"' {
		id, addOK := p.appendNode(Node{Kind: String})
		return id, addOK, true
	}
	return 0, false, false
}

func (p *expressionParser) unaryIdentifier(token string, allowArray bool) (ID, bool) {
	if !allowArray || !p.tokens.take(":") {
		return p.appendNode(Node{Kind: Identifier, Symbol: p.arena.internName(policy.NameVariables, token)})
	}
	return p.unaryArray(token)
}

func (p *expressionParser) unaryArray(token string) (ID, bool) {
	var local [4]ID
	args := local[:0]
	for {
		index, ok := p.unaryMode(false, true)
		if !ok {
			return 0, false
		}
		args = append(args, index)
		if len(args) > MaxExpressionListCount {
			return 0, false
		}
		if !p.tokens.take(":") {
			first, count := p.arena.addArgs(args)
			return p.appendNode(Node{Kind: Array, Symbol: p.arena.internName(policy.NameVariables, token), First: first, Count: count}, args...)
		}
	}
}

func (p *expressionParser) unaryCall(token string) (ID, bool) {
	var local [4]ID
	args := local[:0]
	if p.tokens.take(")") {
		return p.appendNode(Node{Kind: Call, Symbol: p.arena.internName(policy.NameFunctions, token)})
	}
	for {
		if p.allowOmitted {
			if p.tokens.take(")") {
				first, count := p.arena.addArgs(args)
				return p.appendNode(Node{Kind: Call, Symbol: p.arena.internName(policy.NameFunctions, token), First: first, Count: count}, args...)
			}
			if p.tokens.take(",") {
				args = append(args, 0)
				if len(args) > MaxExpressionListCount {
					return 0, false
				}
				continue
			}
		}
		argument, ok := p.conditional()
		if !ok {
			return 0, false
		}
		args = append(args, argument)
		if len(args) > MaxExpressionListCount {
			return 0, false
		}
		if p.tokens.take(")") {
			first, count := p.arena.addArgs(args)
			return p.appendNode(Node{Kind: Call, Symbol: p.arena.internName(policy.NameFunctions, token), First: first, Count: count}, args...)
		}
		if !p.tokens.take(",") {
			return 0, false
		}
	}
}

func (p *expressionParser) binary(next func() (ID, bool), operators ...string) (ID, bool) {
	left, ok := next()
	for {
		operator, exists := p.tokens.peek()
		if !exists || !hasOperator(operators, operator) {
			return left, ok
		}
		p.tokens.pop()
		right, rightOK := next()
		var addOK bool
		left, addOK = p.appendNode(Node{Kind: Binary, Symbol: p.arena.intern(operator), Left: left, Right: right}, left, right)
		ok = ok && rightOK && addOK
	}
}

func hasOperator(operators []string, want string) bool {
	for _, operator := range operators {
		if operator == want {
			return true
		}
	}
	return false
}
