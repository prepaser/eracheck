package expr

import (
	"math"
	"strconv"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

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

// AffineCounter returns the scale and offset of a loop index. Only literal
// terms can scale the counter. The caller verifies the index certificate.
func AffineCounter(c ExprCertificate, counter string) (int, int, bool) {
	budget := len(c.Nodes)
	var visit func(uint32) (int, int, bool)
	visit = func(id uint32) (int, int, bool) {
		budget--
		n, ok := affineCertificateNode(c, id)
		if !ok || budget < 0 {
			return 0, 0, false
		}
		if n.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, n.Symbol, counter) {
			return 1, 0, true
		}
		if n.Kind == ExprUnary && (n.Symbol == "+" || n.Symbol == "-") {
			a, b, ok := visit(n.Left)
			if !ok || n.Symbol == "+" {
				return a, b, ok
			}
			a, aok := value.CheckedSub(0, a)
			b, bok := value.CheckedSub(0, b)
			return a, b, aok && bok
		}
		if n.Kind == ExprBinary {
			a, b, x := visit(n.Left)
			d, e, y := visit(n.Right)
			if x && y {
				switch n.Symbol {
				case "+":
					ac, ao := value.CheckedAdd(a, d)
					bc, bo := value.CheckedAdd(b, e)
					return ac, bc, ao && bo
				case "-":
					ac, ao := value.CheckedSub(a, d)
					bc, bo := value.CheckedSub(b, e)
					return ac, bc, ao && bo
				case "<<":
					if d != 0 || e < 0 || e >= strconv.IntSize-1 {
						return 0, 0, false
					}
					factor := 1 << uint(e)
					ac, ao := value.CheckedMul(a, factor)
					bc, bo := value.CheckedMul(b, factor)
					return ac, bc, ao && bo
				case "*":
					if a == 0 {
						a, b, d, e = d, e, a, b
					}
					if d != 0 {
						return 0, 0, false
					}
					ac, ao := value.CheckedMul(a, e)
					bc, bo := value.CheckedMul(b, e)
					return ac, bc, ao && bo
				}
			}
		}
		return 0, n.Value.Min, n.Kind == ExprInteger && n.Provenance == LiteralProvenance && n.Value.Constant()
	}
	a, b, ok := visit(c.Root)
	return a, b, ok && a != 0
}
