package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func VerifyCompoundAssignmentBounds(target, rhs ExprCertificate, statement uint32, owner, name, operator string, declaration source.ArrayDeclarationWitness, shape source.VariableShapeCapability, authority *graph.CFGAuthority) CompoundDivisionResult {
	switch operator {
	case "+=", "-=", "*=", "&=", "|=", "^=", "<<=", ">>=":
	default:
		return CompoundDivisionResult{}
	}
	if !compoundAssignmentSourceValid(target, rhs, statement, owner, name, declaration, shape, authority, operator) ||
		!expr.CertifiesExpressionConstruction(target) || !expr.CertifiesExpressionConstruction(rhs) {
		return CompoundDivisionResult{}
	}
	kind, known := expr.ZeroDivisionActualKind(rhs, rhs.Root)
	if !known || kind != expr.IntegerValue {
		return CompoundDivisionResult{}
	}
	result, writes, _, complete := compoundDivisionSelectors(target, declaration, nil)
	if result.Kind != CompoundDivisionUnknown || !complete {
		return result
	}
	if operator == "+=" || operator == "-=" {
		if expr.CertifiesLiteralReduction(rhs) || !compoundRHSIsRuntime(rhs, rhs.Root, owner, shape.FunctionIdentity(), authority) {
			return CompoundDivisionResult{}
		}
	}
	var value Value
	var valid bool
	if len(writes) != 0 || expr.ExpressionContainsStatefulCall(rhs, rhs.Root) {
		value, writes, valid, _ = expr.ReplayOrderedNumericExpression(rhs, writes)
	} else {
		value, valid = expr.Verify(rhs)
		valid = valid && expr.CertificatePrefixCompletes(rhs, rhs.Root)
	}
	if !valid || value.Kind != expr.IntegerValue || !value.Known() {
		return CompoundDivisionResult{}
	}
	result, _, _, _ = compoundDivisionSelectors(target, declaration, writes)
	return result
}

func compoundRHSIsRuntime(rhs ExprCertificate, id uint32, owner, identity string, authority *graph.CFGAuthority) bool {
	if id == 0 || int(id) >= len(rhs.Nodes) {
		return false
	}
	node := rhs.Nodes[id]
	switch node.Kind {
	case expr.ExprFact:
		shapes, ok := authority.VariableShapes()
		if !ok {
			return false
		}
		shape, ok := shapes.LookupAt(owner, node.Symbol, identity)
		return ok && shape.IsNumericScalar() && !shape.IsConstant() && shape.CatalogDigest() == authority.SourceDigest()
	case expr.ExprUnary:
		switch node.Symbol {
		case "++", "--", "++post", "--post":
			return true
		default:
			return compoundRHSIsRuntime(rhs, node.Left, owner, identity, authority)
		}
	case expr.ExprBinary:
		return compoundRHSIsRuntime(rhs, node.Left, owner, identity, authority) || compoundRHSIsRuntime(rhs, node.Right, owner, identity, authority)
	}
	return false
}
