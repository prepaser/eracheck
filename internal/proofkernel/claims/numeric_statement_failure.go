package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesAssertionFailure(condition ExprCertificate, statement uint32) bool {
	if condition.EvaluationSources == nil || !condition.SyntaxPolicy.Effective().Debug {
		return false
	}
	source, ok := condition.EvaluationSources.LookupEvaluationSource(statement)
	command, raw := sourceCommandWithPolicy(source, condition.SyntaxPolicy)
	if !ok || command != "ASSERT" || syntax.TrimSpace(raw, condition.SyntaxPolicy) != syntax.TrimSpace(condition.Source, condition.SyntaxPolicy) {
		return false
	}
	if value, ok := expr.CertifiesScalarIncrement(condition); ok {
		return value.Kind == expr.IntegerValue && value.Constant() && value.Min == 0
	}
	if !expr.CertifiesExpressionConstruction(condition) || !expr.CertificatePrefixCompletes(condition, condition.Root) {
		return false
	}
	value, ok := expr.Verify(condition)
	return ok && value.Kind == expr.IntegerValue && value.Constant() && value.Min == 0
}

func CertifiesPowerCommandOverflow(base, exponent ExprCertificate, statement uint32) bool {
	if base.EvaluationSources == nil || exponent.EvaluationSources == nil || base.Profile != exponent.Profile ||
		base.SyntaxPolicy.Revision() != exponent.SyntaxPolicy.Revision() || base.NamePolicy.Revision() != exponent.NamePolicy.Revision() {
		return false
	}
	source, ok := base.EvaluationSources.LookupEvaluationSource(statement)
	other, found := exponent.EvaluationSources.LookupEvaluationSource(statement)
	command, raw := sourceCommandWithPolicy(source, base.SyntaxPolicy)
	args, parsed := syntax.SplitTopLevel(raw)
	if !ok || !found || source != other || command != "POWER" || !parsed || len(args) < 3 ||
		syntax.TrimSpace(args[1], base.SyntaxPolicy) != syntax.TrimSpace(base.Source, base.SyntaxPolicy) ||
		syntax.TrimSpace(args[2], base.SyntaxPolicy) != syntax.TrimSpace(exponent.Source, base.SyntaxPolicy) {
		return false
	}
	var values [2]Value
	ordered := expr.ExpressionContainsStatefulCall(base, base.Root) || expr.ExpressionContainsStatefulCall(exponent, exponent.Root)
	if ordered {
		baseDigest, baseIdentity, baseKnown := numericEvaluationContext(base, statement)
		exponentDigest, exponentIdentity, exponentKnown := numericEvaluationContext(exponent, statement)
		if !baseKnown || !exponentKnown || baseDigest != exponentDigest || baseIdentity != exponentIdentity {
			return false
		}
	}
	var writes map[string]Value
	for i, input := range [...]ExprCertificate{base, exponent} {
		var value Value
		var ok bool
		if ordered {
			value, writes, ok, _ = expr.ReplayOrderedNumericExpression(input, writes)
		} else if expr.CertifiesExpressionConstruction(input) && expr.CertificatePrefixCompletes(input, input.Root) {
			value, ok = expr.Verify(input)
		}
		if !ok || value.Kind != expr.IntegerValue || !value.Constant() {
			return false
		}
		values[i] = value
	}
	return expr.InvalidNumericArgument("POWER", 1, values[:])
}
