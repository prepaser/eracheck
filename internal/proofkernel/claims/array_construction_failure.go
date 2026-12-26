package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesLiteralArrayAssignmentBounds(target, index ExprCertificate, statement uint32, owner, name string, limit int, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) bool {
	return CertifiesLiteralArrayAssignmentAxisBounds(target, index, statement, owner, name, 0, limit, declaration, shape, authority)
}

func CertifiesLiteralArrayAssignmentAxisBounds(target, index ExprCertificate, statement uint32, owner, name string, dimension, limit int, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) bool {
	if statement == 0 || owner == "" || name == "" || limit <= 0 || authority == nil || !authority.Valid() ||
		authority.PolicyRevision() != target.NamePolicy.Revision() || authority.SyntaxPolicy().Revision() != target.SyntaxPolicy.Revision() ||
		authority.Profile() != target.Profile || target.Profile != index.Profile ||
		target.NamePolicy.Revision() != index.NamePolicy.Revision() || target.SyntaxPolicy.Revision() != index.SyntaxPolicy.Revision() ||
		!shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) ||
		shape.IsConstant() || shape.CatalogDigest() != authority.SourceDigest() ||
		declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(owner, declaration) ||
		!CertifiesArrayDeclaration(declaration, target.NamePolicy) && !source.CertifiesArrayValueDeclaration(declaration, target.NamePolicy) ||
		!target.NamePolicy.Equal(NameVariables, declaration.Name, name) {
		return false
	}
	dimensions := source.DeclarationDimensions(declaration)
	if dimension < 0 || dimension >= len(dimensions) || dimensions[dimension] != limit || target.Source == "" || !VerifySourceExpression(target.Source, target) ||
		!expr.CertifiesLiteralReduction(index) {
		return false
	}
	value, ok := Verify(index)
	if !ok || !value.Constant() || value.Min >= 0 && value.Min < limit {
		return false
	}
	if target.Root == 0 || int(target.Root) >= len(target.Nodes) {
		return false
	}
	node := target.Nodes[target.Root]
	args, ok := nodeArgs(target, node)
	offset := 0
	if declaration.CharacterData && len(args) == len(dimensions)+1 {
		offset = 1
	}
	if !ok || node.Kind != ExprArray || len(args) != len(dimensions)+offset || !target.NamePolicy.Equal(NameVariables, node.Symbol, name) ||
		!sameCertificateExpressionAcross(target, args[dimension+offset], index, index.Root) || expr.HasLiteralZeroDivision(target) {
		return false
	}
	_, _, sourceOK := certifiedArrayTargetSource(target, statement, owner, authority)
	if !sourceOK {
		return false
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	return known && digest != "" && identity != "" && digest == authority.SourceDigest() &&
		shape.CatalogDigest() == digest && shape.FunctionIdentity() == identity
}

func CertifiesArrayAssignmentConstructionStopsBeforeRuntime(target, rhs ExprCertificate, statement uint32, owner string, authority *graph.CFGAuthority) bool {
	if target.Source == "" || rhs.Source == "" || target.Profile != rhs.Profile || target.NamePolicy.Revision() != rhs.NamePolicy.Revision() ||
		target.SyntaxPolicy.Revision() != rhs.SyntaxPolicy.Revision() || target.Root == 0 || int(target.Root) >= len(target.Nodes) ||
		target.Nodes[target.Root].Kind != ExprArray {
		return false
	}
	right, ok := certifiedArrayAssignmentSource(target, statement, owner, authority)
	return ok && syntax.TrimSpace(right, target.SyntaxPolicy) == syntax.TrimSpace(rhs.Source, target.SyntaxPolicy) &&
		VerifySourceExpression(target.Source, target) && expr.HasLiteralZeroDivision(rhs)
}

func certifiedArrayAssignmentSource(target ExprCertificate, statement uint32, owner string, authority *graph.CFGAuthority) (string, bool) {
	right, operator, ok := certifiedArrayTargetSource(target, statement, owner, authority)
	return right, ok && (operator == "=" || operator == "'=")
}

func certifiedArrayTargetSource(target ExprCertificate, statement uint32, owner string, authority *graph.CFGAuthority) (string, string, bool) {
	if statement == 0 || owner == "" || authority == nil || !authority.Valid() ||
		authority.PolicyRevision() != target.NamePolicy.Revision() || authority.SyntaxPolicy().Revision() != target.SyntaxPolicy.Revision() ||
		authority.Profile() != target.Profile {
		return "", "", false
	}
	catalog := authority.Catalog()
	if catalog == nil {
		return "", "", false
	}
	snapshot, found := catalog.InspectFunctionSnapshot(owner)
	if !found || !snapshot.Valid() {
		snapshot, found = catalog.InspectEventStatementSnapshot(owner, uint64(statement))
	}
	if !found || !snapshot.Valid() {
		return "", "", false
	}
	for _, line := range snapshot.Body() {
		if line.ID != uint64(statement) || !line.Active || line.Ambiguous || line.ConditionalDepth != 0 {
			continue
		}
		left, right, operator, ok := syntax.StatementAssignmentParts(line.Text, target.SyntaxPolicy)
		if !ok || syntax.TrimSpace(left, target.SyntaxPolicy) != syntax.TrimSpace(target.Source, target.SyntaxPolicy) {
			return "", "", false
		}
		if contracts.AssignmentFor(operator).Valid || operator == "++" || operator == "--" {
			return right, operator, true
		}
		return "", "", false
	}
	return "", "", false
}
