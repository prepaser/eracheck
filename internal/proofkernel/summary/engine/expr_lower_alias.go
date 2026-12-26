package engine

import (
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type ExprCertificate = pkexpr.ExprCertificate

func Verify(certificate ExprCertificate) (value.Value, bool) { return pkexpr.Verify(certificate) }
func VerifySourceExpression(source string, certificate ExprCertificate) bool {
	return pkexpr.VerifySourceExpression(source, certificate)
}

func SourceExpressionIdentifiers(source string) ([]string, bool) {
	return pkexpr.SourceExpressionIdentifiers(source)
}
