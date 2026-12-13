package claims

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

// ArrayIndexAfterNamedSetterWitness binds a mutable array selector to the
// exact expression that evaluates it. The setter is recovered from that same
// source expression; callers cannot provide its value independently.
type ArrayIndexAfterNamedSetterWitness struct {
	Array     string
	Dimension int
	Index     ExprCertificate
}

// CertifiesArrayIndexAfterNamedSetter replays a narrow expression shape in
// runtime order. It accepts one literal VARSETEX target with a pure constant
// value before a bare mutable selector or its :0 alias is read.
func CertifiesArrayIndexAfterNamedSetter(expression ExprCertificate, witness ArrayIndexAfterNamedSetterWitness) (Value, bool) {
	if expression.Source == "" || witness.Array == "" || witness.Dimension < 0 ||
		!VerifySourceExpression(expression.Source, expression) {
		return Unknown(), false
	}
	if _, ok := Verify(witness.Index); !ok {
		return Unknown(), false
	}
	target, ok := postSetterIndexTarget(witness.Index, witness.Index.Root)
	if !ok {
		return Unknown(), false
	}
	state := arrayPrefixMutationState{target: target}
	value, found, valid := replayArrayPrefixAggregate(expression, expression.Root, witness, &state)
	if !valid || !found || !state.setterFound {
		return Unknown(), false
	}
	return value, true
}

// CertifiesArrayIndexAfterNamedSetterWithDeclaration adds the same source
// declaration binding used by ordinary array-index proofs.
func CertifiesArrayIndexAfterNamedSetterWithDeclaration(expression ExprCertificate, witness ArrayIndexAfterNamedSetterWitness, declaration proofsource.ArrayDeclarationWitness, generated bool, catalog VariableSizeCatalog, declarationDimension, limit int) bool {
	if limit <= 0 || declarationDimension < 0 {
		return false
	}
	policy := expression.NamePolicy.Effective()
	if declaration.Source == "" {
		if !generated || !CertifiesGeneratedArrayIndexDeclaration(witness.Array, declarationDimension, limit, policy, catalog) {
			return false
		}
	} else {
		if !CertifiesArrayAggregateDeclaration(declaration, policy) || !policy.Equal(NameVariables, declaration.Name, witness.Array) {
			return false
		}
		dimensions := declarationDimensions(declaration)
		if declarationDimension >= len(dimensions) || dimensions[declarationDimension] != limit {
			return false
		}
	}
	if _, ok := CertifiesArrayIndexAfterNamedSetter(expression, witness); !ok {
		return false
	}
	return certifiesArrayDeclarationDimension(expression, ArrayIndexWitness(witness), declaration, generated, declarationDimension)
}

type arrayPrefixMutationState struct {
	target      string
	setterFound bool
	setterValue Value
}

func replayArrayPrefixAggregate(c ExprCertificate, id uint32, witness ArrayIndexAfterNamedSetterWitness, state *arrayPrefixMutationState) (Value, bool, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return Unknown(), false, false
	}
	root := c.Nodes[id]
	if root.Kind != ExprCall || root.Provenance != BuiltinProvenance || !arrayPrefixMethod(root.Symbol) ||
		!validZeroDivisionCallNodeAt(c, id, root) {
		return Unknown(), false, false
	}
	args, ok := nodeArgs(c, root)
	if !ok || len(args) == 0 || int(args[0]) >= len(c.Nodes) {
		return Unknown(), false, false
	}
	array := c.Nodes[args[0]]
	indices, ok := nodeArgs(c, array)
	if !ok || array.Kind != ExprArray || !c.NamePolicy.Equal(NameVariables, array.Symbol, witness.Array) ||
		witness.Dimension >= len(indices) {
		return Unknown(), false, false
	}
	for _, index := range indices {
		if sameCertificateExpressionAcross(c, index, witness.Index, witness.Index.Root) {
			continue
		}
		if !postSetterLiteralInteger(c, index) {
			return Unknown(), false, false
		}
	}
	order := BuiltinArgumentOrder(root.Symbol, len(args))
	if order == nil {
		return Unknown(), false, false
	}
	for _, sourceIndex := range order {
		if sourceIndex == 0 {
			if state.setterFound && sameCertificateExpressionAcross(c, indices[witness.Dimension], witness.Index, witness.Index.Root) {
				return state.setterValue, true, true
			}
			continue
		}
		argument := c.Nodes[args[sourceIndex]]
		if argument.Kind == ExprCall && argument.Symbol == "VARSETEX" {
			if !replayArrayPrefixSetter(c, args[sourceIndex], argument, state) {
				return Unknown(), false, false
			}
			continue
		}
		if !postSetterLiteralInteger(c, args[sourceIndex]) {
			return Unknown(), false, false
		}
	}
	return Unknown(), false, true
}

func arrayPrefixMethod(name string) bool {
	switch name {
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "MATCH", "INRANGEARRAY":
		return true
	default:
		return false
	}
}

func replayArrayPrefixSetter(c ExprCertificate, id uint32, node ExprNode, state *arrayPrefixMutationState) bool {
	if node.Provenance != BuiltinProvenance || !validZeroDivisionCallNodeAt(c, id, node) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 2 || int(args[0]) >= len(c.Nodes) || c.Nodes[args[0]].Kind != ExprString ||
		c.Nodes[args[0]].Provenance != LiteralProvenance {
		return false
	}
	declaration, ok := namedSetterTargetDeclaration(c, args)
	if !ok || !c.NamePolicy.Equal(NameVariables, declaration.Name, state.target) || state.setterFound ||
		!postSetterLiteralInteger(c, args[1]) {
		return false
	}
	value, ok := verifyRoot(c, args[1])
	if !ok || !value.Constant() || value.Kind != IntegerValue {
		return false
	}
	state.setterFound, state.setterValue = true, value
	return true
}

func postSetterLiteralInteger(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	node := c.Nodes[id]
	return node.Kind == ExprInteger && node.Provenance == LiteralProvenance && node.Value.Constant()
}

func postSetterIndexTarget(c ExprCertificate, id uint32) (string, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return "", false
	}
	node := c.Nodes[id]
	switch node.Kind {
	case ExprFact:
		return node.Symbol, node.Provenance == MutableFactProvenance && node.Present && node.Symbol != ""
	case ExprArray:
		args, ok := nodeArgs(c, node)
		if !ok || len(args) != 1 {
			return "", false
		}
		value, ok := verifyRoot(c, args[0])
		return node.Symbol, ok && value == Constant(0) && node.Symbol != ""
	default:
		return "", false
	}
}
