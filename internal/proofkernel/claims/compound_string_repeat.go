package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func VerifyCompoundStringRepeat(target, rhs ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) (value.Value, bool) {
	if authority == nil || !authority.Valid() || target.Root == 0 || int(target.Root) >= len(target.Nodes) ||
		rhs.Root == 0 || int(rhs.Root) >= len(rhs.Nodes) || rhs.Profile != target.Profile ||
		rhs.NamePolicy.Revision() != target.NamePolicy.Revision() || rhs.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
		!shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) ||
		shape.IsConstant() || shape.CatalogDigest() != authority.SourceDigest() ||
		!VerifySourceExpression(target.Source, target) || !VerifySourceExpression(rhs.Source, rhs) {
		return value.Unknown(), false
	}
	right, operator, ok := certifiedArrayTargetSource(target, statement, owner, authority)
	if !ok || operator != "*=" || syntax.TrimSpace(right, target.SyntaxPolicy) != syntax.TrimSpace(rhs.Source, target.SyntaxPolicy) {
		return value.Unknown(), false
	}
	node := target.Nodes[target.Root]
	switch node.Kind {
	case expr.ExprFact:
		if !target.NamePolicy.Equal(NameVariables, node.Symbol, name) || !shape.IsStringScalar() && !implicitZeroDeclaration(declaration, owner, name, true, target.NamePolicy) {
			return value.Unknown(), false
		}
	case expr.ExprArray:
		if !declaration.String || declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(owner, declaration) ||
			!source.CertifiesArrayValueDeclaration(declaration, target.NamePolicy) ||
			!target.NamePolicy.Equal(NameVariables, declaration.Name, name) || !target.NamePolicy.Equal(NameVariables, node.Symbol, name) || declaration.CharacterData {
			return value.Unknown(), false
		}
		args, ok := nodeArgs(target, node)
		if !ok || len(args) != len(declaration.Dimensions) {
			return value.Unknown(), false
		}
		_, _, _, reached := compoundDivisionSelectors(target, declaration, nil)
		if !reached {
			return value.Unknown(), false
		}
		for word := range strings.FieldsSeq(strings.SplitN(declaration.Source, ",", 2)[0]) {
			if strings.EqualFold(word, "REF") || strings.EqualFold(word, "CONST") {
				return value.Unknown(), false
			}
		}
	default:
		return value.Unknown(), false
	}
	if expr.ExpressionContainsStatefulCall(target, target.Root) || expr.ExpressionContainsStatefulCall(rhs, rhs.Root) ||
		!expr.CertifiesExpressionConstruction(target) || !expr.CertifiesExpressionConstruction(rhs) ||
		!expr.CertificatePrefixCompletes(rhs, rhs.Root) {
		return value.Unknown(), false
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	rhsContext, rhsOK := rhs.EvaluationSources.(expr.EvaluationContextReader)
	if !ok || !rhsOK {
		return value.Unknown(), false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	rhsDigest, rhsIdentity, rhsKnown := rhsContext.LookupEvaluationContext(statement)
	if !known || !rhsKnown || digest == "" || identity == "" || digest != authority.SourceDigest() ||
		shape.FunctionIdentity() != identity || rhsDigest != digest || rhsIdentity != identity {
		return value.Unknown(), false
	}
	count, valid := expr.Verify(rhs)
	return count, valid && count.Kind == value.IntegerValue && count.Known() &&
		(count.Max < 0 || count.Min >= contracts.StringRepeatLimit)
}
