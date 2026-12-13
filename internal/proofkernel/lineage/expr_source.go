package lineage

import "github.com/prepaser/eracheck/internal/proofkernel/syntax"

type sourceExprKind uint8

type summaryExprID = syntax.ID

const (
	sourceInvalid sourceExprKind = iota
	sourceInteger
	sourceString
	sourceIdentifier
	sourceArray
	sourceUnary
	sourceBinary
	sourceConditional
	sourceCall
)

type summaryExprNode struct {
	kind               sourceExprKind
	value              int
	left, right, third syntax.ID
	count              uint16
}

type summaryExprRef struct {
	ref    syntax.Ref
	policy NamePolicy
}

type summaryExprArena struct {
	policy NamePolicy
	syntax SyntaxPolicy
}

func parseSummaryExpressionIn(arena *summaryExprArena, source string) (summaryExprRef, bool) {
	if arena == nil {
		return summaryExprRef{}, false
	}
	if arena.policy == (NamePolicy{}) {
		arena.policy = defaultNamePolicy()
	}
	if arena.syntax == (SyntaxPolicy{}) {
		arena.syntax = defaultSyntaxPolicy()
	}
	parsed := syntax.NewArena()
	ref, ok := syntax.Parse(parsed, source, arena.policy, arena.syntax)
	if !ok {
		return summaryExprRef{}, false
	}
	return summaryExprRef{ref: ref, policy: arena.policy}, true
}

func evalSummaryExpression(expression summaryExprRef, _ map[string]Value, _ map[string]Value) (Value, bool) {
	return evalCompactSourceConstant(expression)
}

func (r summaryExprRef) valid() bool { return r.ref.Valid() }

func (r summaryExprRef) node() summaryExprNode {
	node := r.ref.Node()
	return summaryExprNode{
		kind: sourceExprKind(node.Kind), value: node.Value,
		left: syntax.ID(node.Left), right: syntax.ID(node.Right), third: syntax.ID(node.Third), count: node.Count,
	}
}

func (r summaryExprRef) symbol() string { return r.ref.Symbol() }

func (r summaryExprRef) child(id syntax.ID) summaryExprRef {
	if !r.valid() {
		return summaryExprRef{}
	}
	return summaryExprRef{ref: r.ref.Child(id), policy: r.policy}
}

func (r summaryExprRef) arg(index int) summaryExprRef {
	if !r.valid() {
		return summaryExprRef{}
	}
	child := r.ref.Arg(index)
	if !child.Valid() {
		return summaryExprRef{}
	}
	return summaryExprRef{ref: child, policy: r.policy}
}

func withSourceExpression(source string, use func(summaryExprRef) bool) bool {
	return withSourceExpressionNamePolicy(source, defaultNamePolicy(), defaultSyntaxPolicy(), use)
}

func withSourceExpressionNamePolicy(source string, names NamePolicy, syntaxPolicy SyntaxPolicy, use func(summaryExprRef) bool) bool {
	arena := syntax.NewArena()
	ref, ok := syntax.Parse(arena, source, names, syntaxPolicy)
	return ok && use(summaryExprRef{ref: ref, policy: names})
}

func evalCompactSourceConstant(expression summaryExprRef) (Value, bool) {
	if !expression.valid() {
		return Unknown(), false
	}
	value, state := syntax.EvaluateConstant(expression.ref, nil, expression.policy)
	return value, state == syntax.ConstantKnown
}
