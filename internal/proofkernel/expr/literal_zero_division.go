package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

// HasLiteralZeroDivision checks constant division failures during argument restructuring.
func HasLiteralZeroDivision(c ExprCertificate) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.SourceRoot != 0 && c.SourceRoot != c.Root {
		return false
	}
	source := c
	if c.SourceRoot != 0 {
		source.Root = c.SourceRoot
	}
	if c.Source != "" && !verifySourceExpression(c.Source, source) {
		return false
	}
	if c.Source != "" {
		c.verifiedSource = &verifiedExpressionSource{text: c.Source, root: source.Root}
	}
	if hasUnsafeMutationTarget(c, source.Root) {
		return false
	}
	if !literalZeroDivisionConstructionValid(c, c.Root, make([]bool, len(c.Nodes))) {
		return false
	}
	return literalZeroDivisionNode(c, c.Root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true)
}

func literalZeroDivisionConstructionValid(c ExprCertificate, id uint32, visiting []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	switch node.Kind {
	case ExprFact:
		if c.NamePolicy.Equal(NameVariables, node.Symbol, "RAND") {
			return c.RandCompatibilityKnown && c.RandCompatibility
		}
	case ExprBinary:
		if !zeroDivisionBinaryTypesValid(c, node) {
			return false
		}
		return literalZeroDivisionConstructionValid(c, node.Left, visiting) && literalZeroDivisionConstructionValid(c, node.Right, visiting)
	case ExprUnary, ExprSubstitution:
		if node.Kind == ExprUnary && !validZeroDivisionUnaryOperator(node.Symbol) {
			return false
		}
		if node.Kind == ExprUnary {
			if kind, known := zeroDivisionActualKind(c, node.Left); known && kind != IntegerValue {
				return false
			}
		}
		return literalZeroDivisionConstructionValid(c, node.Left, visiting)
	case ExprConditional:
		if kind, known := zeroDivisionActualKind(c, node.Left); known && kind != IntegerValue {
			return false
		}
		left, leftKnown := zeroDivisionActualKind(c, node.Right)
		right, rightKnown := zeroDivisionActualKind(c, node.Third)
		if leftKnown && rightKnown && left != right {
			return false
		}
		return literalZeroDivisionConstructionValid(c, node.Left, visiting) &&
			literalZeroDivisionConstructionValid(c, node.Right, visiting) &&
			literalZeroDivisionConstructionValid(c, node.Third, visiting)
	case ExprArray, ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		if node.Kind == ExprArray && !literalArrayArityValid(c, node, args) {
			return false
		}
		if node.Kind == ExprArray && c.NamePolicy.Equal(NameVariables, node.Symbol, "RAND") {
			if len(args) > 1 {
				return false
			}
			if len(args) == 0 || int(args[0]) < len(c.Nodes) && (c.Nodes[args[0]].Kind == ExprInteger && c.Nodes[args[0]].Value == Constant(0) || c.Nodes[args[0]].Kind == ExprString && c.Nodes[args[0]].Provenance == LiteralProvenance) {
				if !c.RandCompatibilityKnown || !c.RandCompatibility {
					return false
				}
			}
		}
		if node.Kind == ExprCall && !validZeroDivisionCallNodeAt(c, id, node) {
			return false
		}
		if node.Kind == ExprCall && c.UseVerifierContracts && (node.Symbol == "GETNUM" || node.Symbol == "ERDNAME") {
			if !zeroDivisionKnownMetadataCall(c, node, node.Symbol) {
				return false
			}
			for index := 1; index < len(args); index++ {
				kind, known := zeroDivisionActualKind(c, args[index])
				want := IntegerValue
				if node.Symbol == "GETNUM" && index == 1 {
					want = StringValue
				}
				if !known || kind != want {
					return false
				}
			}
		}
		for index, child := range args {
			if child == 0 && xmlGetOmittedOutput(c, node, index) {
				continue
			}
			if index == 0 && node.Kind == ExprCall && aggregateName(node.Symbol) && child != 0 && int(child) < len(c.Nodes) &&
				c.Nodes[child].Kind == ExprArray {
				if _, authenticated := authenticatedAggregateProof(c, id, node); authenticated {
					selectors, valid := nodeArgs(c, c.Nodes[child])
					if !valid {
						return false
					}
					for _, selector := range selectors {
						if !literalZeroDivisionConstructionValid(c, selector, visiting) {
							return false
						}
					}
					continue
				}
			}
			if !literalZeroDivisionConstructionValid(c, child, visiting) {
				return false
			}
		}
	}
	return true
}

func literalZeroDivisionNode(c ExprCertificate, id uint32, visiting []bool, prefix []uint8, restructure bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	switch node.Kind {
	case ExprBinary:
		if !restructure && contracts.BinaryFor(node.Symbol).DivisorFirst {
			if literalZeroDivisionNode(c, node.Right, visiting, prefix, false) {
				return true
			}
			if !literalReductionPrefixSafe(c, node.Right, prefix, false) {
				return false
			}
			if zeroDivisionBinaryTypesValid(c, node) && literalZero(c, node.Right) {
				return true
			}
			return literalZeroDivisionNode(c, node.Left, visiting, prefix, false)
		}
		if literalZeroDivisionNode(c, node.Left, visiting, prefix, restructure) {
			return true
		}
		if !literalReductionPrefixSafe(c, node.Left, prefix, restructure) {
			return false
		}
		if !restructure && contracts.BinaryFor(node.Symbol).Lazy {
			value, known := literalReductionInt(c, node.Left)
			if !known || skippedBinaryRight(node.Symbol, Constant(value)) {
				return false
			}
		}
		if literalZeroDivisionNode(c, node.Right, visiting, prefix, restructure) {
			return true
		}
		return (node.Symbol == "/" || node.Symbol == "%") && zeroDivisionBinaryTypesValid(c, node) && literalZeroExpression(c, node.Left, visiting) && literalZero(c, node.Right)
	case ExprUnary, ExprSubstitution:
		return literalZeroDivisionNode(c, node.Left, visiting, prefix, restructure)
	case ExprConditional:
		if literalZeroDivisionNode(c, node.Left, visiting, prefix, restructure) {
			return true
		}
		if !literalReductionPrefixSafe(c, node.Left, prefix, restructure) {
			return false
		}
		if !restructure {
			if value, known := literalReductionInt(c, node.Left); known {
				if value != 0 {
					return literalZeroDivisionNode(c, node.Right, visiting, prefix, false)
				}
				return literalZeroDivisionNode(c, node.Third, visiting, prefix, false)
			}
			return literalZeroDivisionNode(c, node.Right, visiting, prefix, false) && literalZeroDivisionNode(c, node.Third, visiting, prefix, false)
		}
		for _, child := range []uint32{node.Right, node.Third} {
			if literalZeroDivisionNode(c, child, visiting, prefix, true) {
				return true
			}
			if !literalReductionPrefixSafe(c, child, prefix, true) {
				return false
			}
		}
	case ExprArray:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		for _, child := range args {
			if literalZeroDivisionNode(c, child, visiting, prefix, restructure) {
				return true
			}
			if !literalReductionPrefixSafe(c, child, prefix, restructure) {
				return false
			}
			if restructure && literalArraySelectorIssue(c, node, child) != noReductionIssue {
				return false
			}
		}
	case ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		if restructure {
			args, ok = loadTimeReductionArguments(c, id, node, args)
			if !ok {
				return false
			}
		} else {
			if !validZeroDivisionCallNodeAt(c, id, node) {
				return false
			}
			args = evaluatedCallArguments(c, node, args)
		}
		for index, child := range args {
			if child == 0 && xmlGetOmittedOutput(c, node, index) {
				continue
			}
			childRestructure := restructure
			if restructure && (key(node.Symbol) == "GETNUM" || key(node.Symbol) == "ERDNAME") && index > 0 {
				childRestructure = false
			}
			if literalZeroDivisionNode(c, child, visiting, prefix, childRestructure) {
				return true
			}
			if !literalReductionPrefixSafe(c, child, prefix, childRestructure) {
				return false
			}
		}
	}
	return false
}

func literalZero(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) || !literalZeroExpression(c, id, make([]bool, len(c.Nodes))) {
		return false
	}
	copy := c
	copy.Source = ""
	copy.SourceRoot = 0
	copy.Root = id
	value, ok := Verify(copy)
	return ok && value.Constant() && value.Kind == IntegerValue && value.Min == 0
}

func literalZeroExpression(c ExprCertificate, id uint32, visiting []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	switch node.Kind {
	case ExprInteger:
		return node.Provenance == LiteralProvenance
	case ExprString:
		return node.Provenance == LiteralProvenance
	case ExprUnary, ExprSubstitution:
		return literalZeroExpression(c, node.Left, visiting)
	case ExprBinary:
		return literalZeroExpression(c, node.Left, visiting) && literalZeroExpression(c, node.Right, visiting)
	case ExprConditional:
		return literalZeroExpression(c, node.Left, visiting) && literalZeroExpression(c, node.Right, visiting) && literalZeroExpression(c, node.Third, visiting)
	case ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		args, ok = loadTimeReductionArguments(c, id, node, args)
		if !ok || !loadTimeReductionFoldableCall(node.Symbol) {
			return false
		}
		for _, child := range args {
			if !literalZeroExpression(c, child, visiting) {
				return false
			}
		}
		copy := c
		copy.Source = ""
		copy.SourceRoot = 0
		copy.Root = id
		value, valid := Verify(copy)
		return valid && value.Constant()
	default:
		return false
	}
}

func literalArrayArityValid(c ExprCertificate, node ExprNode, args []uint32) bool {
	if c.ArrayDeclarations == nil {
		return true
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(node.Symbol)
	if !ok || !arrayDeclarationProofMatches(c, node.Symbol, declaration) || !literalArrayDeclarationShape(declaration) {
		return true
	}
	return len(args) == 0 || len(args) == len(declaration.Dimensions)
}

func literalArrayDeclarationShape(declaration proofsource.Declaration) bool {
	return !declaration.CharacterData && len(declaration.Dimensions) > 0 && len(declaration.Dimensions) <= 3
}
