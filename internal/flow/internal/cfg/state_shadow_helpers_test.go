package cfg

import (
	"fmt"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type abstractStateMismatch struct {
	node                 int
	mapState, otherState flowvalue.Env
}

func (m abstractStateMismatch) Error() string {
	return fmt.Sprintf("abstract state mismatch at CFG node %d: map=%#v other=%#v", m.node, m.mapState, m.otherState)
}

func shadowAbstractCFG(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness) error {
	return shadowAbstractCFGWithEffects(nodes, edges, initial, nil, nil, liveness, "")
}

func shadowAbstractCFGWithEffects(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	liveness *AbstractLiveness,
	functionName string,
) error {
	options := AbstractCFGPropagationOptions{Liveness: liveness, FunctionName: functionName, Hooks: EmptyCFGHooks{}}
	mapStates := propagateAbstractCFGMapWithOptions(nodes, edges, initial, effects, invocations, options)
	factStates := propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, effects, invocations, options).Borrowed()
	if err := compareShadowStates(mapStates, factStates); err != nil {
		return err
	}
	return nil
}

func shadowSmallCFGWithEffects(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	liveness *AbstractLiveness,
	functionName string,
) error {
	options := AbstractCFGPropagationOptions{Liveness: liveness, FunctionName: functionName, Hooks: EmptyCFGHooks{}}
	mapStates := propagateAbstractCFGMapWithOptions(nodes, edges, initial, effects, invocations, options)
	smallStates := propagateAbstractCFGSmallTableWithOptions(nodes, edges, initial, effects, invocations, options).Borrowed()
	return compareShadowStates(mapStates, smallStates)
}

func compareShadowStates(mapStates, otherStates []flowvalue.Env) error {
	if len(mapStates) != len(otherStates) {
		return fmt.Errorf("abstract state count mismatch: map=%d other=%d", len(mapStates), len(otherStates))
	}
	for i := range mapStates {
		if !flowvalue.EqualEnv(mapStates[i], otherStates[i]) {
			return abstractStateMismatch{node: i, mapState: mapStates[i], otherState: otherStates[i]}
		}
	}
	return nil
}
