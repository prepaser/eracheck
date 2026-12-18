package claims

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type CompoundDivisionKind uint8

const (
	CompoundDivisionUnknown CompoundDivisionKind = iota
	CompoundDivisionTargetReached
	CompoundDivisionCannotComplete
	CompoundDivisionConstructionZero
	CompoundDivisionConstructionOverflow
	CompoundDivisionRHSZero
	CompoundDivisionRHSFailure
	CompoundDivisionZero
	CompoundDivisionTargetZero
	CompoundDivisionTargetFailure
	CompoundDivisionBounds
	CompoundDivisionOverflow
)

type CompoundDivisionResult struct {
	Kind      CompoundDivisionKind
	Index     Value
	Dimension int
	Failure   expr.OrderedRuntimeFailure
}

func VerifyCompoundDivision(target, rhs ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) CompoundDivisionResult {
	if !compoundDivisionSourceValid(target, rhs, statement, owner, name, declaration, shape, authority) {
		return CompoundDivisionResult{}
	}
	for _, operand := range [...]ExprCertificate{target, rhs} {
		if expr.CertifiesExpressionConstruction(operand) {
			continue
		}
		if expr.HasLiteralZeroDivision(operand) {
			return CompoundDivisionResult{Kind: CompoundDivisionConstructionZero}
		}
		if expr.HasLiteralDivisionOverflow(operand) {
			return CompoundDivisionResult{Kind: CompoundDivisionConstructionOverflow}
		}
		return CompoundDivisionResult{}
	}
	var divisor Value
	var writes map[string]Value
	var known bool
	if expr.ExpressionContainsStatefulCall(rhs, rhs.Root) {
		var failure expr.OrderedRuntimeFailure
		divisor, writes, known, failure = expr.ReplayOrderedNumericExpression(rhs, nil)
		if failure.Kind == expr.OrderedZeroDivisor {
			return CompoundDivisionResult{Kind: CompoundDivisionRHSZero}
		}
		if failure.Kind != expr.OrderedNoFailure {
			return CompoundDivisionResult{Kind: CompoundDivisionRHSFailure, Failure: failure}
		}
	} else {
		if strings.ContainsAny(rhs.Source, "/%") && expr.HasZeroDivision(rhs) {
			return CompoundDivisionResult{Kind: CompoundDivisionRHSZero}
		}
		divisor, known = expr.Verify(rhs)
		known = known && expr.CertificatePrefixCompletes(rhs, rhs.Root)
	}
	if !known || divisor.Kind != expr.IntegerValue || !divisor.Known() {
		return CompoundDivisionResult{}
	}
	if divisor.Constant() && divisor.Min == 0 {
		return CompoundDivisionResult{Kind: CompoundDivisionZero}
	}
	result, readWrites, indexes, arrayReadComplete := compoundDivisionSelectors(target, declaration, writes)
	if result.Kind != CompoundDivisionUnknown {
		if divisor.Min <= 0 && divisor.Max >= 0 {
			return CompoundDivisionResult{Kind: CompoundDivisionCannotComplete}
		}
		return result
	}
	if divisor.Min <= 0 && divisor.Max >= 0 {
		return CompoundDivisionResult{}
	}
	noOverflow := divisor.Min > -1 || divisor.Max < -1
	if divisor.Constant() && divisor.Min == -1 {
		var value Value
		var valid bool
		node := target.Nodes[target.Root]
		if node.Kind == expr.ExprArray && arrayReadComplete && node.Left != 0 && int(node.Left) < len(target.Nodes) {
			children, ok := nodeArgs(target, node)
			if ok && expr.ArrayFactBindingMatches(target, node, children, indexes) {
				value, valid = expr.ReplayFact(target, target.Nodes[node.Left])
			}
		} else if len(writes) == 0 {
			value, valid = expr.Verify(target)
			valid = valid && expr.CertificatePrefixCompletes(target, target.Root)
		} else if node.Kind == expr.ExprFact {
			value, _, valid, _ = expr.ReplayOrderedNumericExpression(target, writes)
		}
		if valid && value.Constant() && int64(value.Min) == math.MinInt64 {
			return CompoundDivisionResult{Kind: CompoundDivisionOverflow}
		}
		if valid && value.Known() && int64(value.Min) > math.MinInt64 {
			noOverflow = true
		}
	}
	if arrayReadComplete && noOverflow && expr.ExpressionContainsStatefulCall(target, target.Root) {
		result, _, _, _ = compoundDivisionSelectors(target, declaration, readWrites)
		if result.Kind != CompoundDivisionUnknown {
			return result
		}
	}
	return CompoundDivisionResult{Kind: CompoundDivisionTargetReached}
}

func compoundDivisionSelectors(target ExprCertificate, declaration source.ArrayDeclarationWitness, writes map[string]Value) (CompoundDivisionResult, map[string]Value, []Value, bool) {
	if target.Nodes[target.Root].Kind != expr.ExprArray || declaration.CharacterData {
		return CompoundDivisionResult{}, nil, nil, false
	}
	indexes, _ := nodeArgs(target, target.Nodes[target.Root])
	var result CompoundDivisionResult
	values := make([]Value, 0, len(indexes))
	leadingAxesValid := true
	for axis, index := range indexes {
		var value Value
		var valid bool
		if len(writes) == 0 && !expr.ExpressionContainsStatefulCall(target, index) {
			value, valid = expr.VerifyRoot(target, index)
			valid = valid && expr.CertificatePrefixCompletes(target, index)
		}
		if !valid {
			selector := target
			selector.SourceRoot, selector.Root = target.Root, index
			var failure expr.OrderedRuntimeFailure
			value, writes, valid, failure = expr.ReplayOrderedNumericExpression(selector, writes)
			if failure.Kind == expr.OrderedZeroDivisor {
				return CompoundDivisionResult{Kind: CompoundDivisionTargetZero}, nil, nil, false
			}
			if failure.Kind != expr.OrderedNoFailure {
				return CompoundDivisionResult{Kind: CompoundDivisionTargetFailure, Failure: failure}, nil, nil, false
			}
		}
		if !valid || value.Kind != expr.IntegerValue || !value.Known() {
			return CompoundDivisionResult{}, nil, nil, false
		}
		values = append(values, value)
		size := declaration.Dimensions[axis]
		if result.Kind == CompoundDivisionBounds {
			continue
		}
		if leadingAxesValid && (value.Max < 0 || value.Min >= size) {
			result = CompoundDivisionResult{Kind: CompoundDivisionBounds, Index: value, Dimension: axis}
		} else if value.Min < 0 || value.Max >= size {
			leadingAxesValid = false
		}
	}
	return result, writes, values, leadingAxesValid && result.Kind == CompoundDivisionUnknown
}

func compoundDivisionSourceValid(target, rhs ExprCertificate, statement uint32, owner, name string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) bool {
	if authority == nil || !authority.Valid() || target.Root == 0 || int(target.Root) >= len(target.Nodes) ||
		rhs.Profile != target.Profile || rhs.NamePolicy.Revision() != target.NamePolicy.Revision() || rhs.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
		!shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) || shape.IsConstant() ||
		shape.CatalogDigest() != authority.SourceDigest() || !VerifySourceExpression(target.Source, target) ||
		!VerifySourceExpression(rhs.Source, rhs) {
		return false
	}
	right, operator, ok := certifiedArrayTargetSource(target, statement, owner, authority)
	if !ok || operator != "/=" && operator != "%=" || syntax.TrimSpace(right, target.SyntaxPolicy) != syntax.TrimSpace(rhs.Source, target.SyntaxPolicy) {
		return false
	}
	node := target.Nodes[target.Root]
	switch node.Kind {
	case expr.ExprFact:
		if !target.NamePolicy.Equal(NameVariables, node.Symbol, name) || !shape.IsNumericScalar() && !implicitZeroDeclaration(declaration, owner, name, false, target.NamePolicy) {
			return false
		}
	case expr.ExprArray:
		if !source.CertifiesArrayAggregateDeclaration(declaration, target.NamePolicy) || declaration.String ||
			!target.NamePolicy.Equal(NameVariables, declaration.Name, name) || !target.NamePolicy.Equal(NameVariables, node.Symbol, name) {
			return false
		}
		for word := range strings.FieldsSeq(strings.SplitN(declaration.Source, ",", 2)[0]) {
			if strings.EqualFold(word, "REF") || strings.EqualFold(word, "CONST") {
				return false
			}
		}
		args, ok := nodeArgs(target, node)
		offset := 0
		if declaration.CharacterData && len(args) == len(declaration.Dimensions)+1 {
			offset = 1
		}
		if !ok || len(declaration.Dimensions) == 0 || len(args) != len(declaration.Dimensions)+offset {
			return false
		}
	default:
		return false
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	rhsContext, rhsOK := rhs.EvaluationSources.(expr.EvaluationContextReader)
	if !ok || !rhsOK {
		return false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	rhsDigest, rhsIdentity, rhsKnown := rhsContext.LookupEvaluationContext(statement)
	return known && rhsKnown && digest == authority.SourceDigest() && shape.FunctionIdentity() == identity && rhsDigest == digest && rhsIdentity == identity
}

func implicitZeroDeclaration(declaration source.ArrayDeclarationWitness, owner, name string, stringValue bool, policy NamePolicy) bool {
	if declaration.CharacterData || declaration.String != stringValue || declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(owner, declaration) || !source.CertifiesArrayValueDeclaration(declaration, policy) || !policy.Equal(NameVariables, declaration.Name, name) || len(declaration.Dimensions) != 1 || declaration.Dimensions[0] <= 0 {
		return false
	}
	for word := range strings.FieldsSeq(strings.SplitN(declaration.Source, ",", 2)[0]) {
		if strings.EqualFold(word, "REF") || strings.EqualFold(word, "CONST") {
			return false
		}
	}
	return true
}
