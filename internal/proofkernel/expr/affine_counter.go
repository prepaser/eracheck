package expr

import "math"

// AffineCounterOffset identifies a unit-coefficient counter plus a verified
// integer offset in an expression certificate.
// The caller must verify the complete certificate separately.
func AffineCounterOffset(c ExprCertificate, counter string) (int, bool) {
	node, ok := affineCertificateNode(c, c.Root)
	if !ok {
		return 0, false
	}
	if node.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, node.Symbol, counter) {
		return 0, true
	}
	if node.Kind != ExprBinary || node.Symbol != "+" && node.Symbol != "-" {
		return 0, false
	}
	left, leftOK := affineCertificateNode(c, node.Left)
	right, rightOK := affineCertificateNode(c, node.Right)
	if !leftOK || !rightOK {
		return 0, false
	}
	if left.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, left.Symbol, counter) {
		value, ok := affineExactInteger(c, node.Right)
		if !ok || node.Symbol == "-" && value == math.MinInt {
			return 0, false
		}
		if node.Symbol == "-" {
			value = -value
		}
		return value, true
	}
	if node.Symbol == "+" && right.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, right.Symbol, counter) {
		return affineExactInteger(c, node.Left)
	}
	return 0, false
}

func affineCertificateNode(c ExprCertificate, id uint32) (ExprNode, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return ExprNode{}, false
	}
	return c.Nodes[id], true
}

func affineExactInteger(c ExprCertificate, id uint32) (int, bool) {
	c.Root, c.Source = id, ""
	value, ok := Verify(c)
	return value.Min, ok && value.Constant()
}
