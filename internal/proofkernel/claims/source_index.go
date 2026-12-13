package claims

import "github.com/prepaser/eracheck/internal/proofkernel/expr"

type SourceIndexRangeWitness struct {
	Source string
	Value  Value
	Limit  int
}

func CertifiesSourceIndexOutOfBounds(certificate ExprCertificate, witness SourceIndexRangeWitness) bool {
	if witness.Limit <= 0 || !witness.Value.Known() ||
		witness.Value.Min >= 0 && witness.Value.Max < witness.Limit ||
		!expr.VerifySourceExpression(witness.Source, certificate) {
		return false
	}
	actual, ok := expr.Verify(certificate)
	return ok && actual == witness.Value
}
