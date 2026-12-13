package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type ArrayDeclarationProof = evidence.ArrayDeclarationProof

func IssueArrayDeclarationProof(witness proofsource.ArrayDeclarationWitness, policy NamePolicy, catalogDigest ...string) (ArrayDeclarationProof, bool) {
	return expr.IssueArrayDeclarationProof(witness, policy, catalogDigest...)
}

type FactReader = expr.FactReader

func declarationDimensions(witness proofsource.ArrayDeclarationWitness) []int {
	if len(witness.Dimensions) != 0 {
		return witness.Dimensions
	}
	if witness.Dimension == 1 && witness.Size > 0 {
		return []int{witness.Size}
	}
	return nil
}

func nodeArgs(c ExprCertificate, node ExprNode) ([]uint32, bool) {
	if uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return c.Args[node.First : node.First+node.Count], true
}

func verifyRoot(c ExprCertificate, root uint32) (Value, bool) {
	return expr.VerifyRoot(c, root)
}

func validZeroDivisionCallNodeAt(c ExprCertificate, id uint32, node ExprNode) bool {
	return expr.ValidZeroDivisionCallNodeAt(c, id, node)
}

func certificatePrefixCompletes(c ExprCertificate, root uint32) bool {
	return expr.CertificatePrefixCompletes(c, root)
}

func sameCertificateExpressionAcross(left ExprCertificate, leftID uint32, right ExprCertificate, rightID uint32) bool {
	if leftID == 0 || int(leftID) >= len(left.Nodes) || rightID == 0 || int(rightID) >= len(right.Nodes) {
		return false
	}
	a, b := left.Nodes[leftID], right.Nodes[rightID]
	if a.Kind != b.Kind || a.Symbol != b.Symbol || a.Count != b.Count || a.Provenance != b.Provenance || a.Present != b.Present || a.Value != b.Value {
		return false
	}
	return sameCertificateChildrenAcross(left, a, right, b)
}

func sameCertificateChildrenAcross(left ExprCertificate, a ExprNode, right ExprCertificate, b ExprNode) bool {
	switch a.Kind {
	case ExprUnary, ExprSubstitution:
		return sameCertificateExpressionAcross(left, a.Left, right, b.Left)
	case ExprBinary:
		return sameCertificateExpressionAcross(left, a.Left, right, b.Left) && sameCertificateExpressionAcross(left, a.Right, right, b.Right)
	case ExprConditional:
		return sameCertificateExpressionAcross(left, a.Left, right, b.Left) && sameCertificateExpressionAcross(left, a.Right, right, b.Right) && sameCertificateExpressionAcross(left, a.Third, right, b.Third)
	case ExprCall, ExprArray:
		return sameCertificateArgumentsAcross(left, a, right, b)
	}
	return true
}

func sameCertificateArgumentsAcross(left ExprCertificate, a ExprNode, right ExprCertificate, b ExprNode) bool {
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
