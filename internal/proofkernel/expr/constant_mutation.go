package expr

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type variableShapeReader interface {
	LookupVariableShape(string) (source.VariableShapeCapability, uint32, bool)
}

func hasUnsafeMutationTarget(c ExprCertificate, root uint32) bool {
	if c.ArrayDeclarations == nil && c.EvaluationSources == nil {
		return false
	}
	seen := make(map[uint32]bool)
	var visit func(uint32) bool
	visit = func(id uint32) bool {
		if id == 0 || int(id) >= len(c.Nodes) || seen[id] {
			return false
		}
		seen[id] = true
		node := c.Nodes[id]
		switch node.Kind {
		case ExprUnary:
			if node.Symbol == "++" || node.Symbol == "--" || node.Symbol == "++post" || node.Symbol == "--post" {
				if int(node.Left) < len(c.Nodes) && node.Left != 0 && mutationTargetMayBeUnwritable(c, c.Nodes[node.Left]) {
					return true
				}
			}
			return visit(node.Left)
		case ExprSubstitution:
			return visit(node.Left)
		case ExprBinary:
			return visit(node.Left) || visit(node.Right)
		case ExprConditional:
			return visit(node.Left) || visit(node.Right) || visit(node.Third)
		case ExprArray, ExprCall:
			args, ok := nodeArgs(c, node)
			if !ok {
				return false
			}
			for _, id := range args {
				if visit(id) {
					return true
				}
			}
		}
		return false
	}
	return visit(root)
}

func mutationTargetMayBeUnwritable(c ExprCertificate, target ExprNode) bool {
	if target.Kind != ExprFact && target.Kind != ExprArray || target.Symbol == "" {
		return c.Source != "" && c.EvaluationSources != nil
	}
	if capability, ok := boundShape(c, target.Symbol); ok {
		return capability.IsConstant()
	}
	name := target.Symbol
	if base, owner, qualified := strings.Cut(name, "@"); qualified {
		base, known := c.NamePolicy.Normalize(NameVariables, base)
		if !known || base != "LOCAL" && base != "ARG" {
			return c.Source != "" && c.EvaluationSources != nil
		}
		if !c.NamePolicy.Equal(NameFunctions, owner, c.FunctionOwner) {
			name, valid := orderedScalarName(c, target.Symbol)
			return !valid || !validSystemSlotProof(c, name)
		}
		name = base
	}
	if canonical, known := c.NamePolicy.Normalize(NameVariables, name); known {
		if spec, exists := contracts.SystemVariable(canonical); exists {
			available := c.Profile == EngineEmueraEM && spec.EmueraEM || c.Profile == EngineEmuera1824 && spec.Emuera1824 ||
				c.Profile == EngineCommon && spec.EmueraEM && spec.Emuera1824
			return !available || !spec.Writable || spec.Constant || spec.Value != contracts.VariableInteger
		}
	}
	if c.Source != "" && c.EvaluationSources != nil {
		return true
	}
	if c.ArrayDeclarations == nil {
		return false
	}
	declaration, known := c.ArrayDeclarations.LookupArrayDeclaration(target.Symbol)
	if !known || !arrayDeclarationProofMatches(c, target.Symbol, declaration) {
		return false
	}
	fields := strings.FieldsFunc(declaration.Source, func(r rune) bool {
		return syntax.SyntaxSpace(r, c.SyntaxPolicy) || r == ',' || r == '='
	})
	if len(fields) < 3 || fields[0] != "#DIM" && fields[0] != "#DIMS" {
		return false
	}
	constant := false
	for _, field := range fields[1:] {
		if c.NamePolicy.Equal(NameVariables, field, target.Symbol) {
			return constant
		}
		switch field {
		case "CONST":
			constant = true
		case "GLOBAL", "STATIC", "DYNAMIC", "SAVEDATA", "CHARADATA":
		default:
			return false
		}
	}
	return false
}

func boundShape(c ExprCertificate, name string) (source.VariableShapeCapability, bool) {
	reader, ok := c.ArrayDeclarations.(variableShapeReader)
	context, bound := c.EvaluationSources.(EvaluationContextReader)
	if !ok || !bound {
		return source.VariableShapeCapability{}, false
	}
	shape, statement, found := reader.LookupVariableShape(name)
	if !found {
		return source.VariableShapeCapability{}, false
	}
	digest, owner, known := context.LookupEvaluationContext(statement)
	return shape, known && digest != "" && owner != "" && shape.CatalogDigest() == digest && shape.FunctionIdentity() == owner &&
		shape.ValidFor(c.FunctionOwner, name, c.NamePolicy.Revision(), c.SyntaxPolicy.Revision(), c.Profile)
}
