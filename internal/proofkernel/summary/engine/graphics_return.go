package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

// GraphicsReturnGuard describes a direct return whose trailing calls are
// skipped when the buffer is absent. Its state belongs to the caller.
type GraphicsReturnGuard struct {
	Fact           string
	StopsIfPresent bool
}

func GraphicsReturn(authority *graph.CFGAuthority, target string) GraphicsReturnGuard {
	function, _, ok := borrowedCallee(authority, target)
	if !ok || function.ReturnDirective != "#FUNCTION" || len(function.Parameters) != 0 || !verifySummarySignature(function) {
		return GraphicsReturnGuard{}
	}
	nodes := function.CFG.Nodes
	if len(nodes) != 2 || key(nodes[0].Source) != "#FUNCTION" {
		return GraphicsReturnGuard{}
	}
	command, source := sourceCommandWithPolicy(nodes[1].Source, function.SyntaxPolicy)
	if command != "RETURNF" {
		return GraphicsReturnGuard{}
	}
	arena := &summaryExprArena{policy: function.NamePolicy}
	call, ok := parseSummaryExpressionWithPolicies(arena, source, function.NamePolicy, function.SyntaxPolicy)
	if !ok || call.node().kind != sourceCall {
		return GraphicsReturnGuard{}
	}
	name, ok := function.NamePolicy.Normalize(policy.NameFunctions, call.symbol())
	if !ok {
		return GraphicsReturnGuard{}
	}
	if shadow, known := authority.Resolve(policy.NameFunctions, name); shadow || !known {
		return GraphicsReturnGuard{}
	}
	context := summaryArgumentContext(call, nil, nil, nil, authority.Profile())
	required, possible, buffer, _ := expr.GraphicsArgumentBounds(name, int(call.node().count), context)
	fact, ok := expr.ResourceStateResultFactKey("graphics", buffer)
	if !ok {
		return GraphicsReturnGuard{}
	}
	for i := range required {
		if !graphicsGuardInput(call.arg(i), authority) {
			return GraphicsReturnGuard{}
		}
	}
	visitor := summaryMustCallVisitor{policy: function.NamePolicy, profile: authority.Profile(), calls: map[string]bool{}}
	for i := required; i < possible; i++ {
		visitor.visit(call.arg(i))
	}
	for callee := range visitor.calls {
		if stops, known := authority.ResolveNonReturning(callee, function.SyntaxPolicy); known && stops {
			return GraphicsReturnGuard{Fact: fact, StopsIfPresent: true}
		}
	}
	return GraphicsReturnGuard{Fact: fact}
}

func graphicsGuardInput(input summaryExprRef, authority *graph.CFGAuthority) bool {
	node := input.node()
	switch node.kind {
	case sourceInteger:
		return true
	case sourceUnary:
		return graphicsGuardInput(input.child(node.left), authority)
	case sourceBinary:
		return graphicsGuardInput(input.child(node.left), authority) && graphicsGuardInput(input.child(node.right), authority)
	case sourceCall:
		name, ok := input.arena.policy.Normalize(policy.NameFunctions, input.symbol())
		if !ok || name != "RAND" && !summaryPureBuiltinWithPolicy(name, input.arena.policy) {
			return false
		}
		if shadow, known := authority.Resolve(policy.NameFunctions, name); !known || shadow {
			return false
		}
		for i := range int(node.count) {
			if !graphicsGuardInput(input.arg(i), authority) {
				return false
			}
		}
		return true
	}
	return false
}
