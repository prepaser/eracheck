package proof

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func propagateAbstractCFG(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env) []flowvalue.Env {
	return propagateAbstractCFGWithEffects(nodes, edges, initial, nil, nil)
}

func propagateAbstractCFGWithEffects(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation) []flowvalue.Env {
	return propagateAbstractCFGWithLiveness(nodes, edges, initial, effects, invocations, nil)
}

func propagateAbstractCFGWithLiveness(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, liveness *flowcfg.AbstractLiveness) []flowvalue.Env {
	return propagateAbstractCFGWithDynamicForms(nodes, edges, initial, effects, invocations, liveness, "")
}

func propagateAbstractCFGWithDynamicForms(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, liveness *flowcfg.AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGStateTable(
		nodes, edges, initial, effects, invocations, liveness, functionName,
	).Borrowed()
}

func propagateAbstractCFGStateTable(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, liveness *flowcfg.AbstractLiveness, functionName string) flowcfg.States {
	hooks := newRuntimeCFGHooks(nodes, edges, initial, effects, invocations, nil)
	return flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions(
		nodes, edges, initial, effects, invocations,
		flowcfg.AbstractCFGPropagationOptions{Liveness: liveness, FunctionName: functionName, Hooks: hooks},
	)
}

func selectFormScratch(values []*flowir.Arena) *flowir.Arena {
	if len(values) > 0 && values[0] != nil {
		return values[0]
	}
	return flowir.NewExprArena()
}
