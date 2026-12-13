package expr

func CertifiesLiteralReduction(c ExprCertificate) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" || !verifySourceExpression(c.Source, c) {
		return false
	}
	c.verifiedSource = &verifiedExpressionSource{text: c.Source, root: c.Root}
	return literalLoadReductionTerm(c, c.Root)
}

// CertifiesExpressionConstruction authenticates the source and the construction
// phase without requiring an expression that will fail at runtime to have a value.
func CertifiesExpressionConstruction(c ExprCertificate) bool {
	return certifiesExpressionConstruction(c, true)
}

func CertifiesUnreducedExpressionConstruction(c ExprCertificate) bool {
	return certifiesExpressionConstruction(c, false)
}

func certifiesExpressionConstruction(c ExprCertificate, reduce bool) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" {
		return false
	}
	source := c
	if c.SourceRoot != 0 {
		source.Root = c.SourceRoot
	}
	if !verifySourceExpression(c.Source, source) || hasUnsafeMutationTarget(c, source.Root) {
		return false
	}
	c.verifiedSource = &verifiedExpressionSource{text: c.Source, root: source.Root}
	if !literalZeroDivisionConstructionValid(c, source.Root, make([]bool, len(c.Nodes))) ||
		!constructionOperandTypesKnown(c, source.Root, make([]bool, len(c.Nodes))) {
		return false
	}
	if !reduce {
		return true
	}
	return literalReductionFirstIssue(c, source.Root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true) == noReductionIssue
}

func constructionOperandTypesKnown(c ExprCertificate, id uint32, visiting []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	check := func(child uint32) bool { return constructionOperandTypesKnown(c, child, visiting) }
	switch node.Kind {
	case ExprBinary:
		_, left := zeroDivisionActualKind(c, node.Left)
		_, right := zeroDivisionActualKind(c, node.Right)
		return left && right && check(node.Left) && check(node.Right)
	case ExprUnary, ExprSubstitution:
		return check(node.Left)
	case ExprConditional:
		return check(node.Left) && check(node.Right) && check(node.Third)
	case ExprArray, ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		for _, arg := range args {
			if arg != 0 && !check(arg) {
				return false
			}
		}
	}
	return true
}
