package cfg

import (
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

type FunctionSemanticCFG struct {
	Nodes        []Node              `json:"-"`
	FlowEdges    []flowgraph.EdgeSet `json:"-"`
	NeutralEdges []flowgraph.EdgeSet `json:"-"`
	scratchEdges []flowgraph.EdgeSet
}

type FunctionPlanScratch struct {
	Nodes        []Node              `json:"-"`
	SkipEdges    []flowgraph.EdgeSet `json:"-"`
	NeutralEdges []flowgraph.EdgeSet `json:"-"`
}

func BuildFunctionSemanticCFGIn(
	body flowir.Body,
	available map[string]bool,
	nonReturning map[string]bool,
	engine string,
	closedWorld bool,
	scratch *FunctionPlanScratch,
) FunctionSemanticCFG {
	var rawNodes []Node
	var rawSkip, rawNeutral []flowgraph.EdgeSet
	if scratch != nil {
		rawNodes, rawSkip, rawNeutral = scratch.Nodes, scratch.SkipEdges, scratch.NeutralEdges
	}
	nodes := functionCFGNodesInto(body, rawNodes)
	context := NewCFGBuildContext(nodes, available, closedWorld, body.Source.NamePolicy)
	context.nonReturning, context.Engine = nonReturning, engine
	nodes, flowEdges, flowSkip := BuildFunctionCFGTopologyWithContextIn(nodes, context, rawSkip)
	return FinishFunctionSemanticCFG(nodes, flowEdges, flowSkip, rawNeutral, context)
}

func FinishFunctionSemanticCFG(
	nodes []Node,
	flowEdges, flowSkip []flowgraph.EdgeSet,
	neutralScratch []flowgraph.EdgeSet,
	context cfgBuildContext,
) FunctionSemanticCFG {
	neutralEdges, neutralSkip := flowgraph.CloneEdgesInto(neutralScratch, flowEdges), flowSkip
	neutralContext := NewCFGBuildContext(nodes, nil, false, context.namePolicy)
	neutralContext.ApplyStructuredEdges(nodes, neutralSkip)
	neutralContext.ApplyStructuredEdges(nodes, neutralEdges)
	ApplySIFEdges(nodes, neutralEdges, neutralSkip)
	ApplyLoopTransfers(nodes, neutralEdges)
	applyGuardedEdges(nodes, neutralEdges)
	resetFallthroughEdges(flowSkip)
	context.ApplyStructuredEdges(nodes, flowSkip)
	context.ApplyStructuredEdges(nodes, flowEdges)
	ApplySIFEdges(nodes, flowEdges, flowSkip)
	ApplyLoopTransfers(nodes, flowEdges)
	applyGuardedEdges(nodes, flowEdges)
	return FunctionSemanticCFG{
		Nodes: nodes, FlowEdges: flowEdges, NeutralEdges: neutralEdges,
		scratchEdges: flowSkip,
	}
}

func resetFallthroughEdges(edges []flowgraph.EdgeSet) {
	for i := range edges {
		edges[i].First, edges[i].Second, edges[i].Count = 0, 0, 0
		edges[i].Extra = edges[i].Extra[:0]
		if i+1 < len(edges) {
			edges[i] = flowgraph.NewCFGEdgeSet(i + 1)
		}
	}
}

func RecycleFunctionSemanticCFG(scratch *FunctionPlanScratch, cfg FunctionSemanticCFG) {
	clear(cfg.Nodes)
	scratch.Nodes = cfg.Nodes[:0]
	scratch.SkipEdges = recycleCFGEdgeScratch(cfg.scratchEdges)
	scratch.NeutralEdges = recycleCFGEdgeScratch(cfg.NeutralEdges)
}

func recycleCFGEdgeScratch(edges []flowgraph.EdgeSet) []flowgraph.EdgeSet {
	for i := range edges {
		edges[i].First, edges[i].Second, edges[i].Count = 0, 0, 0
		edges[i].Extra = edges[i].Extra[:0]
	}
	return edges[:0]
}
