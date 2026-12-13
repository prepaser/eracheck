package engine

import (
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type ExprNodeKind = pkexpr.ExprNodeKind
type Provenance = pkexpr.Provenance
type ExprNode = pkexpr.ExprNode
type ExprCertificate = pkexpr.ExprCertificate
type Fact = pkexpr.Fact

const (
	ExprInvalid             = pkexpr.ExprInvalid
	ExprInteger             = pkexpr.ExprInteger
	ExprString              = pkexpr.ExprString
	ExprFact                = pkexpr.ExprFact
	ExprArray               = pkexpr.ExprArray
	ExprUnary               = pkexpr.ExprUnary
	ExprBinary              = pkexpr.ExprBinary
	ExprConditional         = pkexpr.ExprConditional
	ExprCall                = pkexpr.ExprCall
	ExprSubstitution        = pkexpr.ExprSubstitution
	LiteralProvenance       = pkexpr.LiteralProvenance
	MutableFactProvenance   = pkexpr.MutableFactProvenance
	ImmutableFactProvenance = pkexpr.ImmutableFactProvenance
	SummaryProvenance       = pkexpr.SummaryProvenance
	BuiltinProvenance       = pkexpr.BuiltinProvenance
)

func Verify(certificate ExprCertificate) (value.Value, bool) { return pkexpr.Verify(certificate) }
func VerifySourceExpression(source string, certificate ExprCertificate) bool {
	return pkexpr.VerifySourceExpression(source, certificate)
}

func SourceExpressionIdentifiers(source string) ([]string, bool) {
	return pkexpr.SourceExpressionIdentifiers(source)
}
