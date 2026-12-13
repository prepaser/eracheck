package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func ReachedArrayAssignmentFailure(target ExprCertificate, values []ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) expr.OrderedRuntimeFailure {
	if !validArrayAssignmentValues(target, values, statement, owner, name, declaration, shape, authority) {
		return expr.OrderedRuntimeFailure{}
	}
	outcome := expr.ReplayOrderedNumericSequence(values)
	if outcome.Completion != expr.CompletionFailed {
		return expr.OrderedRuntimeFailure{}
	}
	return outcome.Failure
}

func validArrayAssignmentValues(target ExprCertificate, values []ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) bool {
	if len(values) < 2 || authority == nil || !authority.Valid() || target.Root == 0 || int(target.Root) >= len(target.Nodes) ||
		declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(owner, declaration) ||
		!source.CertifiesArrayValueDeclaration(declaration, target.NamePolicy) ||
		!target.NamePolicy.Equal(NameVariables, declaration.Name, name) || target.Nodes[target.Root].Kind != expr.ExprArray ||
		!target.NamePolicy.Equal(NameVariables, target.Nodes[target.Root].Symbol, name) ||
		!shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) || shape.IsConstant() ||
		shape.CatalogDigest() != authority.SourceDigest() || !VerifySourceExpression(target.Source, target) ||
		!expr.CertifiesExpressionConstruction(target) {
		return false
	}
	for word := range strings.FieldsSeq(strings.SplitN(declaration.Source, ",", 2)[0]) {
		if strings.EqualFold(word, "REF") || strings.EqualFold(word, "CONST") {
			return false
		}
	}
	right, operator, ok := certifiedArrayTargetSource(target, statement, owner, authority)
	if !ok || operator != "=" || declaration.String {
		return false
	}
	parts, ok := syntax.SplitTopLevel(right)
	if !ok || len(parts) != len(values) {
		return false
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	if !known || digest == "" || identity == "" || digest != authority.SourceDigest() || shape.FunctionIdentity() != identity {
		return false
	}
	for i, value := range values {
		other, ok := value.EvaluationSources.(expr.EvaluationContextReader)
		if !ok || value.Profile != target.Profile || value.NamePolicy.Revision() != target.NamePolicy.Revision() ||
			value.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
			syntax.TrimSpace(parts[i], target.SyntaxPolicy) != syntax.TrimSpace(value.Source, target.SyntaxPolicy) ||
			!VerifySourceExpression(value.Source, value) {
			return false
		}
		otherDigest, otherIdentity, known := other.LookupEvaluationContext(statement)
		if !known || otherDigest != digest || otherIdentity != identity {
			return false
		}
	}
	return true
}

func CompletedArrayAssignmentWrites(target ExprCertificate, values []ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) (map[string]Value, bool) {
	if !validArrayAssignmentValues(target, values, statement, owner, name, declaration, shape, authority) || declaration.CharacterData || len(declaration.Dimensions) != 1 {
		return nil, false
	}
	indexes, ok := nodeArgs(target, target.Nodes[target.Root])
	if !ok || len(indexes) != 1 || expr.ExpressionContainsStatefulCall(target, indexes[0]) {
		return nil, false
	}
	outcome := expr.ReplayOrderedNumericSequence(values)
	if outcome.Completion != expr.CompletionNormal {
		return nil, false
	}
	selector := target
	selector.SourceRoot, selector.Root = target.Root, indexes[0]
	index, _, complete, _ := expr.ReplayOrderedNumericExpression(selector, outcome.Writes)
	if !complete || !index.Constant() || index.Min < 0 || index.Min > declaration.Dimensions[0]-len(values) {
		return nil, false
	}
	return outcome.Writes, true
}
