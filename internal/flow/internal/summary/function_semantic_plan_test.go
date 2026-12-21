package summary

import (
	"reflect"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFunctionSemanticPlanMatchesSeparateConsumers(t *testing.T) {
	lines := []string{"@F", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"}
	function := flowir.Function{Name: "F"}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": function})["F"]
	plan := buildFunctionSemanticPlan(
		body, flowcall.StructuredReturnCFG, summaryContext{}, nil, nil,
		map[string]bool{"F": true}, false,
	)
	cfg := flowcfg.BuildFunctionSemanticCFGIn(body, map[string]bool{"F": true}, nil, "", false, nil)
	wantReturns := structuredReturnPlanFromCFG(cfg.Nodes, flowgraph.ReachableCFGNodes(cfg.NeutralEdges))
	if !reflect.DeepEqual(plan.returnPlan.Structured, wantReturns) {
		t.Fatalf("returns = %#v, want %#v", plan.returnPlan.Structured, wantReturns)
	}
	wantFlow := summaryControlFlowFromFunction(cfg.Nodes, cfg.FlowEdges, body)
	if !reflect.DeepEqual(plan.flow, wantFlow) {
		t.Fatalf("flow = %#v, want %#v", plan.flow, wantFlow)
	}
	if plan.flow.Nodes[0].Source != 2 || plan.flow.Nodes[len(plan.flow.Nodes)-1].Source != -1 {
		t.Fatalf("source indexes = %#v", plan.flow.Nodes)
	}
}

func TestFunctionSemanticPlanScratchResetsAndReusesNodes(t *testing.T) {
	lines := []string{"@F", "IF X", "X = 1", "ENDIF"}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": {Name: "F"}})["F"]
	scratch := flowcfg.FunctionPlanScratch{}
	first := buildFunctionSemanticPlanIn(
		body, flowcall.StructuredReturnNone, summaryContext{}, functionPlanBuildOptions{scratch: &scratch},
	)
	if len(scratch.Nodes) != 0 || len(scratch.SkipEdges) != 0 || len(scratch.NeutralEdges) != 0 ||
		cap(scratch.Nodes) < 4 || cap(scratch.SkipEdges) < 4 || cap(scratch.NeutralEdges) < 4 {
		t.Fatalf("scratch capacities = nodes %d skip %d neutral %d", cap(scratch.Nodes), cap(scratch.SkipEdges), cap(scratch.NeutralEdges))
	}
	nodeCapacity := cap(scratch.Nodes)
	skipCapacity, neutralCapacity := cap(scratch.SkipEdges), cap(scratch.NeutralEdges)
	for i, node := range scratch.Nodes[:nodeCapacity] {
		if node.Source != nil {
			t.Fatalf("node %d retained source references: %#v", i, node)
		}
	}
	for _, edges := range [][]flowgraph.EdgeSet{scratch.SkipEdges[:skipCapacity], scratch.NeutralEdges[:neutralCapacity]} {
		for i := range edges {
			if edges[i].Len() != 0 {
				t.Fatalf("edge %d retained targets: %#v", i, edges[i])
			}
		}
	}
	firstFlow := cloneSummaryEdges(first.flow.Edges)
	buildFunctionSemanticPlanIn(
		body, flowcall.StructuredReturnNone, summaryContext{}, functionPlanBuildOptions{scratch: &scratch},
	)
	if cap(scratch.Nodes) != nodeCapacity || cap(scratch.SkipEdges) != skipCapacity || cap(scratch.NeutralEdges) != neutralCapacity {
		t.Fatalf("scratch capacities changed to nodes %d skip %d neutral %d", cap(scratch.Nodes), cap(scratch.SkipEdges), cap(scratch.NeutralEdges))
	}
	if !reflect.DeepEqual(first.flow.Edges, firstFlow) {
		t.Fatalf("scratch reuse mutated retained flow: got %#v want %#v", first.flow.Edges, firstFlow)
	}
}

func TestFunctionSemanticPlanJoinsRefValuesAcrossReturns(t *testing.T) {
	lines := []string{"@SET", "IF LOCAL", "ARG = 1", "ELSE", "ARG = 2", "ENDIF", "RETURN"}
	function := flowir.Function{Name: "SET", ParamNames: []string{"ARG"}, ParamRefs: []bool{true}}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"SET": function})["SET"]
	context := summaryContext{function: function}
	effects := map[string]flowcall.Summary{"SET": {RefWhole: map[int]bool{0: true}}}
	plan := buildFunctionSemanticPlan(
		body, flowcall.StructuredReturnNone, context, effects, nil,
		map[string]bool{"SET": true}, false,
	)
	result := executeFunctionSemanticPlan(plan, context, functionPlanExecution{
		effects: effects, nonReturning: func(string) bool { return false },
		pure: func(bool, string) bool { return false },
	})
	post, mayReturn := result.post, result.mayReturn
	if !mayReturn {
		t.Fatal("explicit return was not observed")
	}
	value, ok := post.refs[0]
	if !ok || !value.Known() || value.Min != 1 || value.Max != 2 {
		t.Fatalf("REF value = %#v", post.refs)
	}

	lines[4] = "PRINTL unchanged"
	body = summaryTestBodies("test.erb", lines, map[string]flowir.Function{"SET": function})["SET"]
	plan = buildFunctionSemanticPlan(
		body, flowcall.StructuredReturnNone, context, effects, nil,
		map[string]bool{"SET": true}, false,
	)
	result = executeFunctionSemanticPlan(plan, context, functionPlanExecution{
		effects: effects, nonReturning: func(string) bool { return false },
		pure: func(bool, string) bool { return false },
	})
	post = result.post
	if _, ok := post.refs[0]; ok {
		t.Fatalf("partially written REF was treated as exact: %#v", post.refs)
	}
}

func TestFunctionSemanticPlanProducesReturnPostStateAndControlTogether(t *testing.T) {
	lines := []string{"@SET", "#FUNCTION", "IF LOCAL", "ARG = 1", "ELSE", "ARG = 2", "ENDIF", "RETURNF 3"}
	function := flowir.Function{
		Name: "SET", Expression: true, Definite: true,
		ParamNames: []string{"ARG"}, ParamRefs: []bool{true},
	}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"SET": function})["SET"]
	context := summaryContext{function: function}
	effects := map[string]flowcall.Summary{"SET": {RefWhole: map[int]bool{0: true}}}
	plan := buildSolverFunctionSemanticPlanIn(
		body, flowcall.StructuredReturnCFG, context, solverFunctionPlanOptions{
			engine: "common", build: functionPlanBuildOptions{available: map[string]bool{"SET": true}},
		},
	)
	result := executeFunctionSemanticPlan(plan, context, functionPlanExecution{
		effects: effects, nonReturning: func(string) bool { return false },
		pure: func(bool, string) bool { return false },
	})

	if !result.mayReturn || !result.returns.hasReturn || result.returns.returnValue != flowvalue.Constant(3) {
		t.Fatalf("return result = %#v", result)
	}
	value, ok := result.post.refs[0]
	if !ok || !value.Known() || value.Min != 1 || value.Max != 2 {
		t.Fatalf("REF post-state = %#v", result.post.refs)
	}
}

func cloneSummaryEdges(edges []flowgraph.EdgeSet) []flowgraph.EdgeSet {
	return flowgraph.CloneEdges(edges)
}
