package cfg

import (
	"fmt"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func stateBackendCompile(sources []string) ([]Node, []flowgraph.EdgeSet, []flowgraph.EdgeSet) {
	nodes := make([]Node, len(sources))
	for i, source := range sources {
		nodes[i] = testCFGNode(source)
	}
	compiled := compileFunction(nodes, nil, false)
	return compiled.Nodes, compiled.Edges, compiled.SkipEdges
}

func stateBackendOptions(liveness *AbstractLiveness, functionName string) AbstractCFGPropagationOptions {
	return AbstractCFGPropagationOptions{
		Liveness: liveness, FunctionName: functionName, Hooks: EmptyCFGHooks{},
	}
}

func stateBackendMap(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, stateBackendOptions(liveness, functionName))
}

func stateBackendSmall(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGSmallTableWithOptions(nodes, edges, initial, nil, nil, stateBackendOptions(liveness, functionName)).Borrowed()
}

func stateBackendOverlay(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGOverlayTableWithOptions(nodes, edges, initial, nil, nil, stateBackendOptions(liveness, functionName)).Borrowed()
}

func stateBackendFact(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGFactWithOptions(nodes, edges, initial, nil, nil, stateBackendOptions(liveness, functionName))
}

func stateBackendFactNative(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness, functionName string) []flowvalue.Env {
	return propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, nil, nil, stateBackendOptions(liveness, functionName)).Borrowed()
}

func stateBackendEqualEnvs(t testingT, left, right []flowvalue.Env) {
	t.Helper()
	if len(left) != len(right) {
		t.Fatalf("state count = %d, want %d", len(left), len(right))
	}
	for i := range left {
		if !flowvalue.EqualEnv(left[i], right[i]) {
			t.Fatalf("node %d: got=%#v want=%#v", i, left[i], right[i])
		}
	}
}

type testingT interface {
	Helper()
	Fatalf(string, ...any)
}

func shadowOverlayStateBackend(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	liveness *AbstractLiveness,
	functionName string,
) error {
	mapStates := stateBackendMap(nodes, edges, initial, liveness, functionName)
	overlayStates := stateBackendOverlay(nodes, edges, initial, liveness, functionName)
	if len(mapStates) != len(overlayStates) {
		return fmt.Errorf("abstract state count mismatch: map=%d overlay=%d", len(mapStates), len(overlayStates))
	}
	for i := range mapStates {
		if !flowvalue.EqualEnv(mapStates[i], overlayStates[i]) {
			return fmt.Errorf("abstract state mismatch at CFG node %d: map=%#v overlay=%#v", i, mapStates[i], overlayStates[i])
		}
	}
	return nil
}

func stateBackendNode(source string) Node { return testCFGNode(source) }
