package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func CertifiesArrayAssignmentSpan(target, index ExprCertificate, values, indexes []ExprCertificate, count *lineage.RuntimeFactLineageWitness, statement uint32, owner, name string, limit int, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority, wantZero bool) (Value, int, bool) {
	if limit <= 0 || authority == nil || !authority.Valid() || declaration.SourceAuthority == nil ||
		!declaration.SourceAuthority.ValidConsumer(owner, declaration) || !source.CertifiesArrayValueDeclaration(declaration, target.NamePolicy) ||
		len(declaration.Dimensions) == 0 || declaration.Dimensions[len(declaration.Dimensions)-1] != limit ||
		!target.NamePolicy.Equal(NameVariables, declaration.Name, name) ||
		!shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) || shape.IsConstant() ||
		shape.CatalogDigest() != authority.SourceDigest() || index.Profile != target.Profile ||
		index.NamePolicy.Revision() != target.NamePolicy.Revision() || index.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
		!VerifySourceExpression(target.Source, target) ||
		!expr.CertifiesExpressionConstruction(target) {
		return Value{}, 0, false
	}
	right, operator, ok := certifiedArrayTargetSource(target, statement, owner, authority)
	if !ok || operator != "=" && operator != "'=" {
		return Value{}, 0, false
	}
	var parts []string
	if declaration.String && operator == "=" {
		if _, plain := runtimelex.PlainFormText(right); !plain || len(values) != 0 {
			return Value{}, 0, false
		}
	} else {
		parts, ok = syntax.SplitTopLevel(right)
		if !ok || len(values) == 0 || len(parts) != len(values) || declaration.String != (operator == "'=") {
			return Value{}, 0, false
		}
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return Value{}, 0, false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	if !known || digest == "" || identity == "" || digest != authority.SourceDigest() ||
		shape.CatalogDigest() != digest || shape.FunctionIdentity() != identity {
		return Value{}, 0, false
	}
	sameContext := func(c ExprCertificate) bool {
		context, ok := c.EvaluationSources.(expr.EvaluationContextReader)
		if !ok {
			return false
		}
		otherDigest, otherIdentity, known := context.LookupEvaluationContext(statement)
		return known && otherDigest == digest && otherIdentity == identity
	}
	var writes map[string]Value
	for i, value := range values {
		if value.Profile != target.Profile || value.NamePolicy.Revision() != target.NamePolicy.Revision() ||
			value.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
			syntax.TrimSpace(parts[i], target.SyntaxPolicy) != syntax.TrimSpace(value.Source, target.SyntaxPolicy) ||
			!expr.CertifiesExpressionConstruction(value) {
			return Value{}, 0, false
		}
		var result Value
		var valid bool
		if expr.ExpressionContainsStatefulCall(value, value.Root) || len(writes) != 0 && !expr.CertifiesLiteralReduction(value) {
			if !sameContext(value) {
				return Value{}, 0, false
			}
			result, writes, valid, _ = expr.ReplayOrderedNumericExpression(value, writes)
		} else {
			result, valid = expr.Verify(value)
			valid = valid && expr.CertificatePrefixCompletes(value, value.Root)
		}
		if !valid || (result.Kind == expr.StringValue) != declaration.String {
			return Value{}, 0, false
		}
	}
	if target.Root == 0 || int(target.Root) >= len(target.Nodes) {
		return Value{}, 0, false
	}
	node := target.Nodes[target.Root]
	args, ok := nodeArgs(target, node)
	offset := 0
	if declaration.CharacterData && len(args) == len(declaration.Dimensions)+1 {
		offset = 1
	}
	if !ok || node.Kind != ExprArray || len(args) != len(declaration.Dimensions)+offset || len(indexes) != len(args) ||
		!target.NamePolicy.Equal(NameVariables, node.Symbol, name) {
		return Value{}, 0, false
	}
	var evaluated []Value
	failureAxis := -1
	for axis, selector := range indexes {
		if selector.Profile != target.Profile || selector.NamePolicy.Revision() != target.NamePolicy.Revision() ||
			selector.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
			!sameCertificateExpressionAcross(target, args[axis], selector, selector.Root) {
			return Value{}, 0, false
		}
		var value Value
		var valid bool
		if len(writes) != 0 || expr.ExpressionContainsStatefulCall(selector, selector.Root) {
			if !sameContext(selector) {
				return Value{}, 0, false
			}
			var failure expr.OrderedRuntimeFailure
			value, writes, valid, failure = expr.ReplayOrderedNumericExpression(selector, writes)
			if wantZero && failure.Kind == expr.OrderedZeroDivisor {
				return Value{}, axis, sameCertificateExpressionAcross(target, args[axis], index, index.Root)
			}
		} else {
			if wantZero && expr.HasZeroDivision(selector) {
				return Value{}, axis, sameCertificateExpressionAcross(target, args[axis], index, index.Root)
			}
			value, valid = expr.Verify(selector)
			valid = valid && expr.CertificatePrefixCompletes(selector, selector.Root)
		}
		if !valid || !value.Constant() {
			return Value{}, 0, false
		}
		if axis < len(indexes)-1 && axis >= offset && failureAxis < 0 &&
			(value.Min < 0 || value.Min >= declaration.Dimensions[axis-offset]) {
			failureAxis = axis - offset
		}
		evaluated = append(evaluated, value)
	}
	if wantZero {
		return Value{}, 0, false
	}
	if declaration.CharacterData {
		if offset != 1 || count == nil || count.Fact != "CHARANUM" || count.CFG.Authority != authority ||
			count.Node < 0 || count.Node >= len(count.CFG.Nodes) || count.CFG.FunctionIdentity != shape.FunctionIdentity() ||
			!lineage.VerifyRuntimeFactLineage(*count) {
			return Value{}, 0, false
		}
		left, value, assignment, matched := syntax.StatementAssignmentParts(count.CFG.Nodes[count.Node].Source, target.SyntaxPolicy)
		if !matched || assignment != operator || syntax.TrimSpace(left, target.SyntaxPolicy) != syntax.TrimSpace(target.Source, target.SyntaxPolicy) ||
			syntax.TrimSpace(value, target.SyntaxPolicy) != syntax.TrimSpace(right, target.SyntaxPolicy) {
			return Value{}, 0, false
		}
		character := evaluated[0]
		if character.Min < 0 || character.Max >= count.Value.Min {
			return Value{}, 0, false
		}
	}
	if failureAxis >= 0 {
		return evaluated[failureAxis+offset], failureAxis, sameCertificateExpressionAcross(target, args[failureAxis+offset], index, index.Root)
	}
	start := evaluated[len(evaluated)-1]
	if !start.Constant() || start.Min >= 0 && start.Min < limit && start.Min <= limit-len(values) {
		return Value{}, 0, false
	}
	return start, len(declaration.Dimensions) - 1, sameCertificateExpressionAcross(target, args[len(args)-1], index, index.Root)
}
