package expr

type ArithmeticFailure uint8

const (
	NoArithmeticFailure ArithmeticFailure = iota
	NumericDomainFailure
	DivisionOverflow
)

func HasLiteralDivisionOverflow(c ExprCertificate) bool {
	if !CertifiesUnreducedExpressionConstruction(c) {
		return false
	}
	return literalReductionFirstIssue(c, c.Root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true) == overflowReductionIssue
}

func ReachedArithmeticFailure(c ExprCertificate) ArithmeticFailure {
	if !CertifiesExpressionConstruction(c) {
		return NoArithmeticFailure
	}
	c.verifiedSource = &verifiedExpressionSource{text: c.Source, root: c.Root}
	c.arithmeticFailures = true
	result := validateZeroDivisionNode(c, c.Root, make([]bool, len(c.Nodes)))
	if result.valid && result.fault {
		return result.arithmetic
	}
	return NoArithmeticFailure
}

func runtimeNumericDomainFailure(c ExprCertificate, call ExprNode, args []uint32) bool {
	name := key(call.Symbol)
	count := 1
	switch name {
	case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT":
	case "GETBIT", "POWER":
		count = 2
	case "BARSTR":
		count = 3
	default:
		return false
	}
	if len(args) != count {
		return false
	}
	var values [3]Value
	for i, arg := range args {
		value, valid := verifyRoot(c, arg)
		if !valid || value.Kind != IntegerValue || !value.Known() {
			return false
		}
		values[i] = value
	}
	index := 0
	if count > 1 {
		index = 1
	}
	return InvalidNumericArgument(name, index, values[:count]) || name == "BARSTR" && InvalidNumericArgument(name, 2, values[:count])
}

func InvalidNumericArgument(name string, index int, values []Value) bool {
	if index < 0 || index >= len(values) {
		return false
	}
	value := values[index]
	switch name {
	case "ABS":
		return value.Constant() && value.Min == minInt()
	case "SQRT", "CBRT":
		return value.Max < 0
	case "LOG", "LOG10":
		return value.Max <= 0
	case "EXPONENT":
		return value.Min >= 44
	case "GETBIT":
		return value.Max < 0 || value.Min >= 64
	case "POWER":
		return len(values) >= 2 && values[0].Constant() && values[1].Constant() && builtinPowerOverflows(values[0].Min, values[1].Min)
	case "BARSTR":
		if index == 1 {
			return value.Max <= 0
		}
		return index == 2 && values[1].Min > 0 && (value.Max <= 0 || value.Min >= 100)
	}
	return false
}
