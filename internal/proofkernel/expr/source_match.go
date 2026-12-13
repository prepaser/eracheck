package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type verifiedExpressionSource struct {
	text string
	root uint32
}

func verifySourceExpression(source string, c ExprCertificate) bool {
	if source == "" || c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	arena := syntax.NewArena()
	ref, ok := syntax.ParseExecution(arena, source, c.NamePolicy, c.SyntaxPolicy)
	return ok && matchSourceNode(ref, c, c.Root, map[uint32]bool{})
}

// VerifySourceExpression replays source syntax against a compact expression
// certificate without exposing the parser arena or its mutable storage.
func VerifySourceExpression(source string, c ExprCertificate) bool {
	return verifySourceExpression(source, c)
}

// MatchSourceExpressionRef matches a parsed source subexpression against the
// indicated certificate node using the source-bound FOR witness rules.
func MatchSourceExpressionRef(ref syntax.Ref, c ExprCertificate, id uint32) bool {
	return matchSourceExpressionRef(ref, c, id, make(map[uint32]bool))
}

func matchSourceExpressionRef(ref syntax.Ref, c ExprCertificate, id uint32, visiting map[uint32]bool) bool {
	if !ref.Valid() || id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer delete(visiting, id)
	source, node := ref.Node(), c.Nodes[id]
	child := func(source syntax.Ref, target uint32) bool {
		return matchSourceExpressionRef(source, c, target, visiting)
	}
	equalName := func(namespace policy.NameNamespace) bool {
		return policy.KeyWithPolicy(node.Symbol, c.NamePolicy, namespace) == policy.KeyWithPolicy(ref.Symbol(), c.NamePolicy, namespace)
	}
	switch source.Kind {
	case syntax.Integer:
		return node.Kind == ExprInteger && node.Value == Constant(source.Value)
	case syntax.String:
		return node.Kind == ExprString && node.Symbol == ref.Symbol()
	case syntax.Identifier:
		return node.Kind == ExprFact && equalName(policy.NameVariables)
	case syntax.Unary:
		return node.Kind == ExprUnary && node.Symbol == ref.Symbol() && child(ref.Child(source.Left), node.Left)
	case syntax.Binary:
		return node.Kind == ExprBinary && node.Symbol == ref.Symbol() && child(ref.Child(source.Left), node.Left) && child(ref.Child(source.Right), node.Right)
	case syntax.Conditional:
		return node.Kind == ExprConditional && child(ref.Child(source.Left), node.Left) && child(ref.Child(source.Right), node.Right) && child(ref.Child(source.Third), node.Third)
	case syntax.Array, syntax.Call:
		want, namespace := ExprArray, policy.NameVariables
		if source.Kind == syntax.Call {
			want, namespace = ExprCall, policy.NameFunctions
		}
		args, ok := nodeArgs(c, node)
		if !ok || node.Kind != want || !equalName(namespace) || len(args) != int(source.Count) {
			return false
		}
		for index, id := range args {
			if !child(ref.Arg(index), id) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func matchSourceNode(ref syntax.Ref, c ExprCertificate, id uint32, active map[uint32]bool) bool {
	if !ref.Valid() || id == 0 || int(id) >= len(c.Nodes) || active[id] {
		return false
	}
	active[id] = true
	defer delete(active, id)
	node := c.Nodes[id]
	source := ref.Node()
	symbol := ref.Symbol()
	child := func(r syntax.Ref, childID uint32) bool { return matchSourceNode(r, c, childID, active) }
	switch source.Kind {
	case syntax.Integer:
		return node.Kind == ExprInteger && node.Value == Constant(source.Value)
	case syntax.String:
		return node.Kind == ExprString && node.Symbol == symbol
	case syntax.Identifier:
		return node.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, node.Symbol, symbol)
	case syntax.Array:
		if node.Kind != ExprArray || !c.NamePolicy.Equal(NameVariables, node.Symbol, symbol) {
			return false
		}
		return matchSourceArgs(ref, c, node, active)
	case syntax.Unary:
		return node.Kind == ExprUnary && node.Symbol == symbol && child(ref.Child(source.Left), node.Left)
	case syntax.Binary:
		return node.Kind == ExprBinary && node.Symbol == symbol && child(ref.Child(source.Left), node.Left) && child(ref.Child(source.Right), node.Right)
	case syntax.Conditional:
		return node.Kind == ExprConditional && child(ref.Child(source.Left), node.Left) && child(ref.Child(source.Right), node.Right) && child(ref.Child(source.Third), node.Third)
	case syntax.Call:
		return node.Kind == ExprCall && c.NamePolicy.Equal(NameFunctions, node.Symbol, symbol) && matchSourceArgs(ref, c, node, active)
	default:
		return false
	}
}

func matchSourceArgs(ref syntax.Ref, c ExprCertificate, node ExprNode, active map[uint32]bool) bool {
	args := ref.Args()
	children, ok := nodeArgs(c, node)
	if !ok || len(args) != len(children) {
		return false
	}
	for index, argument := range args {
		if !argument.Valid() || children[index] == 0 {
			if argument.Valid() || children[index] != 0 || !xmlGetOmittedOutput(c, node, index) {
				return false
			}
			continue
		}
		if !matchSourceNode(argument, c, children[index], active) {
			return false
		}
	}
	return true
}

func xmlGetOmittedOutput(c ExprCertificate, node ExprNode, index int) bool {
	return node.Kind == ExprCall && node.Provenance == BuiltinProvenance && c.UseVerifierContracts &&
		c.Profile == EngineEmueraEM && node.Count == 4 && index == 2 &&
		(c.NamePolicy.Equal(NameFunctions, node.Symbol, "XML_GET") || c.NamePolicy.Equal(NameFunctions, node.Symbol, "XML_GET_BYNAME"))
}
