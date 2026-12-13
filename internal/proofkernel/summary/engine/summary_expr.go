package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// Solver expression references bind syntax storage to the active name and shadow policy.
type summaryExprID = pksyntax.ID

type summaryExprNode struct {
	kind               sourceExprKind
	symbol             uint32
	value              int
	left, right, third summaryExprID
	first              uint32
	count              uint16
}

type summaryExprArena struct {
	impl     *pksyntax.Arena
	pages    [][]summaryExprNode
	args     []summaryExprID
	count    uint32
	policy   policy2.NamePolicy
	shadowed map[string]bool
}

type summaryExprRef struct {
	arena *summaryExprArena
	id    summaryExprID
}

type summaryExprMark struct{ impl pksyntax.Mark }

const (
	maxSummaryExpressionDepth     = pksyntax.MaxExpressionDepth
	maxSummaryExpressionListCount = pksyntax.MaxExpressionListCount
)

func (a *summaryExprArena) ensure() {
	if a.impl == nil {
		a.impl = pksyntax.NewArena()
	}
	if a.policy == (policy2.NamePolicy{}) {
		a.policy = defaultNamePolicy()
	}
	a.impl.SetPolicy(a.policy)
	a.sync()
}

func (a *summaryExprArena) sync() {
	if a.impl == nil {
		a.count = 0
		a.pages = nil
		a.args = nil
		return
	}
	a.count = a.impl.NodeCount()
	pageCount := a.impl.PageCount()
	if cap(a.pages) < pageCount {
		a.pages = make([][]summaryExprNode, pageCount)
	} else {
		a.pages = a.pages[:pageCount]
	}
	argCount := a.impl.ArgCount()
	if cap(a.args) < argCount {
		a.args = make([]summaryExprID, argCount)
	} else {
		a.args = a.args[:argCount]
	}
}

func (a *summaryExprArena) reset() {
	a.ensure()
	a.impl.Reset()
	a.policy = defaultNamePolicy()
	a.impl.SetPolicy(a.policy)
	a.sync()
}

func (a *summaryExprArena) mark() summaryExprMark {
	a.ensure()
	return summaryExprMark{impl: a.impl.Mark()}
}

func (r summaryExprRef) syntaxRef() pksyntax.Ref {
	if r.arena == nil || r.arena.impl == nil {
		return pksyntax.Ref{}
	}
	return r.arena.impl.Ref(r.id)
}

func (r summaryExprRef) valid() bool { return r.syntaxRef().Valid() }

func sourceKind(kind pksyntax.Kind) sourceExprKind {
	switch kind {
	case pksyntax.Integer:
		return sourceInteger
	case pksyntax.String:
		return sourceString
	case pksyntax.Identifier:
		return sourceIdentifier
	case pksyntax.Array:
		return sourceArray
	case pksyntax.Unary:
		return sourceUnary
	case pksyntax.Binary:
		return sourceBinary
	case pksyntax.Conditional:
		return sourceConditional
	case pksyntax.Call:
		return sourceCall
	default:
		return sourceInvalid
	}
}

func (r summaryExprRef) node() summaryExprNode {
	node := r.syntaxRef().Node()
	return summaryExprNode{
		kind: sourceKind(node.Kind), symbol: node.Symbol, value: node.Value,
		left: summaryExprID(node.Left), right: summaryExprID(node.Right), third: summaryExprID(node.Third),
		first: node.First, count: node.Count,
	}
}

func (r summaryExprRef) child(id summaryExprID) summaryExprRef {
	return summaryExprRef{arena: r.arena, id: id}
}

func (r summaryExprRef) symbol() string { return r.syntaxRef().Symbol() }

func (r summaryExprRef) arg(index int) summaryExprRef {
	child := r.syntaxRef().Arg(index)
	if !child.Valid() {
		return summaryExprRef{}
	}
	return summaryExprRef{arena: r.arena, id: child.ID()}
}

func parseSummaryExpressionIn(arena *summaryExprArena, source string) (summaryExprRef, bool) {
	policy := defaultNamePolicy()
	if arena != nil && arena.policy.Configured {
		policy = arena.policy
	}
	return parseSummaryExpressionWithPolicies(arena, source, policy, defaultSyntaxPolicy())
}

func parseSummaryExpressionWithPolicies(arena *summaryExprArena, source string, names policy2.NamePolicy, syntax policy2.SyntaxPolicy) (summaryExprRef, bool) {
	if arena == nil {
		return summaryExprRef{}, false
	}
	arena.policy = names
	arena.ensure()
	mark := arena.mark()
	expression, ok := pksyntax.Parse(arena.impl, source, names, syntax)
	arena.sync()
	if !ok {
		arena.impl.Rewind(mark.impl)
		arena.sync()
		return summaryExprRef{}, false
	}
	return summaryExprRef{arena: arena, id: expression.ID()}, true
}
