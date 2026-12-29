package engine

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type factMap map[string]expr.Fact

func (facts factMap) Lookup(name string) (expr.Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}

func sameCertificateArgumentsAcross(left expr.ExprCertificate, a expr.ExprNode, right expr.ExprCertificate, b expr.ExprNode) bool {
	leftArgs, leftOK := nodeArgs(left, a)
	rightArgs, rightOK := nodeArgs(right, b)
	if !leftOK || !rightOK || len(leftArgs) != len(rightArgs) {
		return false
	}
	for index := range leftArgs {
		if !sameCertificateExpressionAcross(left, leftArgs[index], right, rightArgs[index]) {
			return false
		}
	}
	return true
}

func sameCertificateExpressionAcross(left expr.ExprCertificate, leftID uint32, right expr.ExprCertificate, rightID uint32) bool {
	leftNode, leftOK := certificateNode(left, leftID)
	rightNode, rightOK := certificateNode(right, rightID)
	if !leftOK || !rightOK || leftNode.Kind != rightNode.Kind || leftNode.Provenance != rightNode.Provenance || leftNode.Symbol != rightNode.Symbol || leftNode.Value != rightNode.Value {
		return false
	}
	switch leftNode.Kind {
	case expr.ExprUnary, expr.ExprSubstitution:
		return sameCertificateExpressionAcross(left, leftNode.Left, right, rightNode.Left)
	case expr.ExprBinary:
		return sameCertificateExpressionAcross(left, leftNode.Left, right, rightNode.Left) && sameCertificateExpressionAcross(left, leftNode.Right, right, rightNode.Right)
	case expr.ExprConditional:
		return sameCertificateExpressionAcross(left, leftNode.Left, right, rightNode.Left) && sameCertificateExpressionAcross(left, leftNode.Right, right, rightNode.Right) && sameCertificateExpressionAcross(left, leftNode.Third, right, rightNode.Third)
	case expr.ExprCall, expr.ExprArray:
		return sameCertificateArgumentsAcross(left, leftNode, right, rightNode)
	}
	return true
}

func characterCatalogTestSource(identity, source string, conditional bool) source2.CharacterCatalogSource {
	digest := sha256.Sum256([]byte(source))
	return source2.CharacterCatalogSource{Identity: identity, Source: source, SHA256: hex.EncodeToString(digest[:]), Conditional: conditional}
}

func literalCertificate(value int) expr.ExprCertificate {
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(value)}},
		Root:  1,
	}
}

func stringCertificate(value string) expr.ExprCertificate {
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprString, Provenance: expr.LiteralProvenance, Symbol: value, Value: String(value)}},
		Root:  1,
	}
}

func certificateNode(c expr.ExprCertificate, id uint32) (expr.ExprNode, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return expr.ExprNode{}, false
	}
	return c.Nodes[id], true
}
func nodeArgs(c expr.ExprCertificate, node expr.ExprNode) ([]uint32, bool) {
	if uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return c.Args[node.First : node.First+node.Count], true
}
