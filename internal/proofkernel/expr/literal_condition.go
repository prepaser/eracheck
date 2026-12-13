package expr

// VerifyLiteralCondition authenticates both the source expression and the
// complete certificate tree. Facts, arrays, calls, and substitutions are not
// literals even when short-circuit evaluation would avoid them.
func VerifyLiteralCondition(source string, certificate ExprCertificate) (int, bool) {
	if !VerifySourceExpression(source, certificate) || !literalExpression(certificate, certificate.Root, map[uint32]bool{}) {
		return 0, false
	}
	return VerifyCondition(certificate)
}

func literalExpression(certificate ExprCertificate, id uint32, visiting map[uint32]bool) bool {
	if id == 0 || int(id) >= len(certificate.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer delete(visiting, id)
	node := certificate.Nodes[id]
	child := func(id uint32) bool { return literalExpression(certificate, id, visiting) }
	switch node.Kind {
	case ExprInteger, ExprString:
		return node.Provenance == LiteralProvenance
	case ExprUnary:
		return child(node.Left)
	case ExprBinary:
		return child(node.Left) && child(node.Right)
	case ExprConditional:
		return child(node.Left) && child(node.Right) && child(node.Third)
	default:
		return false
	}
}
