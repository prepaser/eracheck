package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

// replayArrayMSortZero handles the source-bound single scalar update preceding a name expression.
func replayArrayMSortZero(c ExprCertificate) bool {
	if c.Source == "" || c.Profile != EngineEmueraEM || c.Facts == nil || c.ArrayDeclarations == nil || c.EvaluationSources == nil {
		return false
	}
	node := c.Nodes[c.Root]
	if node.Kind != ExprCall || node.Symbol != "ARRAYMSORTEX" || node.Provenance != BuiltinProvenance || !validZeroDivisionCallNodeAt(c, c.Root, node) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 4 || args[0] == 0 || args[1] == 0 || args[2] == 0 || args[3] == 0 || int(args[0]) >= len(c.Nodes) || int(args[1]) >= len(c.Nodes) || int(args[2]) >= len(c.Nodes) || int(args[3]) >= len(c.Nodes) {
		return false
	}
	name, list := c.Nodes[args[0]], c.Nodes[args[1]]
	if name.Kind != ExprCall || name.Symbol != "TOSTR" || !arrayReferenceValid(c, list, true, true, true) {
		return false
	}
	if !literalZeroExpression(c, args[3], make([]bool, len(c.Nodes))) {
		return false
	}
	length, valid := verifyRoot(c, args[3])
	if !valid || !length.Constant() || length.Min == 0 {
		return false
	}
	update := c.Nodes[args[2]]
	if update.Symbol != "++" && update.Symbol != "--" {
		return false
	}
	target, ok := scalarMutationTarget(c, update)
	if !ok || !authenticatedScalarMutation(c, target, true) {
		return false
	}
	facts := &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
	c.Facts = facts
	initial, ok := replayFact(c, target)
	if !ok || !initial.Constant() {
		return false
	}
	post, ok := scalarMutationPost(update.Symbol, initial)
	if !ok || !post.Constant() || !preflightZeroDivisionNode(c, args[0], make([]bool, len(c.Nodes))) {
		return false
	}
	var replay func(uint32, int) (Value, bool, bool)
	replay = func(id uint32, depth int) (Value, bool, bool) {
		if id == 0 || int(id) >= len(c.Nodes) || depth > 64 {
			return Unknown(), false, false
		}
		n := c.Nodes[id]
		switch n.Kind {
		case ExprInteger, ExprString:
			return n.Value, n.Provenance == LiteralProvenance, false
		case ExprFact:
			value, valid := replayFact(c, n)
			if !valid || !value.Constant() || n.Symbol != target.Symbol {
				return Unknown(), false, false
			}
			return post, true, false
		case ExprCall:
			children, valid := nodeArgs(c, n)
			if !valid || n.Symbol != "TOSTR" || n.Provenance != BuiltinProvenance || len(children) != 1 || !validZeroDivisionCallNodeAt(c, id, n) {
				return Unknown(), false, false
			}
			v, valid, fault := replay(children[0], depth+1)
			if !valid || fault {
				return v, valid, fault
			}
			v, valid = builtinTOSTR([]Value{v})
			return v, valid, false
		case ExprBinary:
			if n.Symbol != "+" && n.Symbol != "-" && n.Symbol != "*" && n.Symbol != "/" && n.Symbol != "%" {
				return Unknown(), false, false
			}
			first, second := n.Left, n.Right
			if contracts.BinaryFor(n.Symbol).DivisorFirst {
				first, second = second, first
			}
			a, valid, fault := replay(first, depth+1)
			if !valid || fault {
				return a, valid, fault
			}
			if (n.Symbol == "/" || n.Symbol == "%") && a == Constant(0) {
				return Unknown(), true, true
			}
			b, valid, fault := replay(second, depth+1)
			if !valid || fault {
				return b, valid, fault
			}
			if first != n.Left {
				a, b = b, a
			}
			v, valid := replayBinaryValues(n.Symbol, a, true, b, true)
			return v, valid, false
		}
		return Unknown(), false, false
	}
	_, valid, fault := replay(args[0], 0)
	return valid && fault && facts.unchanged()
}

func arrayMSortHasOptionMutation(c ExprCertificate) bool {
	node := c.Nodes[c.Root]
	if node.Kind != ExprCall || node.Symbol != "ARRAYMSORTEX" {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 4 {
		return false
	}
	return expressionContainsStatefulCall(c, args[2], map[uint32]bool{}) || expressionContainsStatefulCall(c, args[3], map[uint32]bool{})
}

func arrayReferenceValid(c ExprCertificate, node ExprNode, stringType, writable, rankOne bool) bool {
	name := node.Symbol
	if node.Kind != ExprFact && node.Kind != ExprArray || name == "" || c.ArrayDeclarations == nil || c.EvaluationSources == nil {
		return false
	}
	decl, ok := c.ArrayDeclarations.LookupArrayDeclaration(name)
	if !ok || !arrayDeclarationProofMatches(c, name, decl) || decl.StringType != stringType || decl.CharacterData || len(decl.Dimensions) == 0 || len(decl.Dimensions) > 3 || rankOne && len(decl.Dimensions) != 1 {
		return false
	}
	for _, size := range decl.Dimensions {
		if size < 1 {
			return false
		}
	}
	if node.Kind == ExprArray {
		selectors, ok := nodeArgs(c, node)
		if !ok || len(selectors) != len(decl.Dimensions) {
			return false
		}
		for i, selector := range selectors {
			if !literalZeroExpression(c, selector, make([]bool, len(c.Nodes))) {
				return false
			}
			value, ok := literalReductionInt(c, selector)
			if !ok || value < 0 || value >= decl.Dimensions[i] {
				return false
			}
		}
	}
	reader, ok := c.ArrayDeclarations.(variableShapeReader)
	if !ok {
		return false
	}
	shape, statement, ok := reader.LookupVariableShape(name)
	context, contextOK := c.EvaluationSources.(EvaluationContextReader)
	if !ok || !contextOK || writable && shape.IsConstant() {
		return false
	}
	digest, owner, ok := context.LookupEvaluationContext(statement)
	return ok && digest != "" && digest == c.ArrayCatalogDigest && shape.CatalogDigest() == digest && owner != "" && shape.FunctionIdentity() == owner && shape.ValidFor(c.FunctionOwner, name, c.NamePolicy.Revision(), c.SyntaxPolicy.Revision(), c.Profile)
}

func arrayMSortFirstOptionZero(c ExprCertificate) bool {
	node := c.Nodes[c.Root]
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 4 || args[0] == 0 || int(args[0]) >= len(c.Nodes) || args[1] == 0 || int(args[1]) >= len(c.Nodes) || args[2] == 0 || int(args[2]) >= len(c.Nodes) || !validZeroDivisionCallNodeAt(c, c.Root, node) {
		return false
	}
	first, list := c.Nodes[args[0]], c.Nodes[args[1]]
	if !(first.Kind == ExprString && first.Provenance == LiteralProvenance || first.Kind == ExprCall && first.Symbol == "TOSTR" && validZeroDivisionCallNodeAt(c, args[0], first) || arrayReferenceValid(c, first, false, true, true) || arrayReferenceValid(c, first, true, false, false)) {
		return false
	}
	if !arrayReferenceValid(c, list, true, true, true) || expressionContainsStatefulCall(c, args[2], map[uint32]bool{}) {
		return false
	}
	result := validateZeroDivisionNode(c, args[2], make([]bool, len(c.Nodes)))
	return result.valid && result.fault
}
