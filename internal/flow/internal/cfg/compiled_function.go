package cfg

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
)

type compiledFunction struct {
	Nodes            []Node              `json:"-"`
	Edges, SkipEdges []flowgraph.EdgeSet `json:"-"`
}

func compileFunction(nodes []Node, available map[string]bool, closedProfile bool, policies ...pkpolicy.NamePolicy) compiledFunction {
	return CompileFunctionWithOptions(nodes, available, nil, closedProfile, "", policies...)
}

func CompileFunctionWithOptions(nodes []Node, available, nonReturning map[string]bool, closedProfile bool, engine string, policies ...pkpolicy.NamePolicy) compiledFunction {
	context := NewCFGBuildContext(nodes, available, closedProfile, policies...)
	context.nonReturning = nonReturning
	context.Engine = engine
	nodes, edges, skipEdges := buildFunctionCFGTopologyWithContext(nodes, context)
	context.ApplyStructuredEdges(nodes, skipEdges)
	context.ApplyStructuredEdges(nodes, edges)
	applyGuardedEdges(nodes, skipEdges)
	applyGuardedEdges(nodes, edges)
	return compiledFunction{Nodes: nodes, Edges: edges, SkipEdges: skipEdges}
}
