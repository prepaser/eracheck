package runtimelex

type Precedence uint8

const (
	NotBinary Precedence = iota
	Logical
	Bitwise
	Equality
	Relational
	Shift
	Additive
	Multiplicative
)

func BinaryPrecedence(op string) Precedence {
	switch op {
	case "&&", "||", "^^", "!&", "!|":
		return Logical
	case "&", "|", "^":
		return Bitwise
	case "==", "!=":
		return Equality
	case "<", "<=", ">", ">=":
		return Relational
	case "<<", ">>":
		return Shift
	case "+", "-":
		return Additive
	case "*", "/", "%":
		return Multiplicative
	}
	return NotBinary
}

func ExpressionPair(pair string) bool {
	return pair == "++" || pair == "--" || len(pair) == 2 && BinaryPrecedence(pair) != NotBinary
}

// CASE IS also accepts a single equals sign. Keep the longest token for validation.
func CaseOperator(text string) string {
	if len(text) >= 2 && BinaryPrecedence(text[:2]) != NotBinary {
		return text[:2]
	}
	if text != "" && (text[0] == '=' || BinaryPrecedence(text[:1]) != NotBinary) {
		return text[:1]
	}
	return ""
}
