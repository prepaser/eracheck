package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/testsupport"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type mapOracleResult struct {
	states  []flowvalue.Env
	release func()
}

type mapOracleRunner func(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	liveness *AbstractLiveness,
) mapOracleResult

func mapOracleReferenceRunner(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness) mapOracleResult {
	return mapOracleResult{states: mapOraclePropagateReference(nodes, edges, initial, liveness), release: func() {}}
}

func mapOraclePropagateReference(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness) []flowvalue.Env {
	return mapOraclePropagateReferenceWithEffects(nodes, edges, initial, nil, nil, liveness, "")
}

func mapOraclePropagateReferenceWithEffects(
	nodes []Node,
	edges []flowgraph.EdgeSet,
	initial flowvalue.Env,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	liveness *AbstractLiveness,
	functionName string,
) []flowvalue.Env {
	context := abstractCFGMapContext{
		nodes: nodes, edges: edges, effects: effects, invocations: invocations,
		liveness: liveness, functionName: functionName,
	}
	in := make([]flowvalue.Env, len(nodes))
	if len(nodes) == 0 {
		return in
	}
	in[0] = flowvalue.CloneEnv(initial)
	if liveness != nil {
		pruneAbstractEnv(in[0], liveness, 0)
	}
	work := []int{0}
	var widening FactWideningTracker
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if in[i] == nil {
			continue
		}
		out := mapOracleTransferNode(context, in[i], i)
		unownedStored := false
		for edge := 0; edge < edges[i].Len(); edge++ {
			next := edges[i].At(edge)
			candidate, feasible, owned := refineEdgeLiveOwned(nodes, i, next, out, liveness)
			if !feasible {
				continue
			}
			if !owned && liveness != nil && edges[i].Len() > 1 {
				candidate, owned = cloneEdgeLiveAbstractEnv(candidate, liveness, i, next), true
			}
			candidate, changed := storeAbstractCFGMapEdge(context, &widening, in, abstractCFGMapEdge{
				at: i, next: next, candidate: candidate, owned: owned,
			}, &unownedStored)
			if changed {
				in[next] = candidate
				work = append(work, next)
			}
		}
	}
	return in
}

func mapOracleTransferNode(context abstractCFGMapContext, in flowvalue.Env, index int) flowvalue.Env {
	node := context.nodes[index]
	invocations := context.invocations[node.Location()]
	out := flowvalue.CloneEnv(in)
	if node.StringMayAlias {
		invalidateStringAliases(floweval.MapTransferAccess(out, context.namePolicy, context.authority))
	}
	if node.RawStringAssignment {
		transferRawStringAssignment(node, floweval.MapTransferAccess(out, context.namePolicy, context.authority),
			&floweval.FormattedCallContext{Statement: CfgNodeIR(node), Effects: context.effects, Invocations: invocations, Runtime: context.runtimeProof})
	} else {
		out = testsupport.TransferAbstractIR(
			CfgNodeIR(node), out, context.effects, invocations, node.Calls(), true, true,
			context.authority, context.namePolicy,
		)
	}
	return out
}

func mapOracleCandidateRunner(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, liveness *AbstractLiveness) mapOracleResult {
	scratch := &Frame{}
	return mapOracleResult{
		states:  propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, AbstractCFGPropagationOptions{Liveness: liveness, Scratch: scratch, Hooks: EmptyCFGHooks{}}),
		release: scratch.ReleaseMapStates,
	}
}

func TestLeasedMapPropagationCallResourceAndBuiltinParity(t *testing.T) {
	nodes := []Node{
		testCFGNode(`MAP_CREATE "A"`),
		testCFGNode(`X = MAP_EXIST("A")`),
		testCFGNodeAt("CALL F, X", 3),
		testCFGNode("SETBIT X, 1"),
		testCFGNode(`MAP_RELEASE "A"`),
	}
	compiled := compileFunction(nodes, nil, false)
	nodes, edges, skip := compiled.Nodes, compiled.Edges, compiled.SkipEdges
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	effects := map[string]flowcall.Summary{"F": {Globals: map[string]bool{"G": true}}}
	at := flowir.Location{File: "test.erb", Line: 3}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {{Target: "F"}}}
	initial := flowvalue.Env{"G": flowvalue.Constant(1)}
	reference := mapOraclePropagateReferenceWithEffects(nodes, edges, initial, effects, invocations, nil, "TEST")
	scratch := &Frame{}
	candidate := propagateAbstractCFGMapWithOptions(nodes, edges, initial, effects, invocations, AbstractCFGPropagationOptions{
		FunctionName: "TEST", Scratch: scratch, Hooks: EmptyCFGHooks{},
	})
	assertMapOracleEqual(t, reference, candidate)
	assertMapOracleIndependent(t, candidate)
	scratch.ReleaseMapStates()
}

func TestMapPropagationCandidateMatchesReference(t *testing.T) {
	for _, scenario := range mapOracleScenarios() {
		t.Run(scenario.name, func(t *testing.T) {
			reference := mapOracleReferenceRunner(scenario.nodes, scenario.edges, scenario.initial, scenario.liveness)
			defer reference.release()
			candidate := mapOracleCandidateRunner(scenario.nodes, scenario.edges, scenario.initial, scenario.liveness)
			defer candidate.release()
			assertMapOracleEqual(t, reference.states, candidate.states)
			assertMapOracleIndependent(t, candidate.states)
		})
	}
}

func assertMapOracleIndependent(t *testing.T, states []flowvalue.Env) {
	t.Helper()
	const marker = "$LEASE-ALIAS-CHECK"
	for i, state := range states {
		if state == nil {
			continue
		}
		state[marker] = flowvalue.Constant(i + 1)
		for j, other := range states {
			if i == j || other == nil {
				continue
			}
			if _, aliased := other[marker]; aliased {
				t.Fatalf("states %d and %d share a map", i, j)
			}
		}
		delete(state, marker)
	}
}

func TestLeasedMapPropagationReducesAllocations(t *testing.T) {
	scratch := &Frame{}
	defer scratch.ReleaseMapStates()
	var reference, candidate float64
	for _, scenario := range mapOracleScenarios()[1:] {
		reference += testing.AllocsPerRun(25, func() {
			mapOracleBenchmarkSink = mapOraclePropagateReference(scenario.nodes, scenario.edges, scenario.initial, scenario.liveness)
		})
		candidate += testing.AllocsPerRun(25, func() {
			mapOracleBenchmarkSink = propagateAbstractCFGMapWithOptions(scenario.nodes, scenario.edges, scenario.initial, nil, nil, AbstractCFGPropagationOptions{
				Liveness: scenario.liveness, Scratch: scratch, Hooks: EmptyCFGHooks{},
			})
			scratch.Reset()
		})
	}
	if candidate >= reference {
		t.Fatalf("leased allocations = %.1f, reference = %.1f", candidate, reference)
	}
}

func assertMapOracleEqual(t *testing.T, reference, candidate []flowvalue.Env) {
	t.Helper()
	if len(reference) != len(candidate) {
		t.Fatalf("state count: reference=%d candidate=%d", len(reference), len(candidate))
	}
	for i := range reference {
		if !flowvalue.EqualEnv(reference[i], candidate[i]) {
			t.Fatalf("node %d: reference=%#v candidate=%#v", i, reference[i], candidate[i])
		}
	}
}

func BenchmarkMapPropagationRunners(b *testing.B) {
	for _, scenario := range mapOracleScenarios() {
		b.Run(scenario.name+"/reference", func(b *testing.B) {
			mapOracleBenchmarkRunner(b, mapOracleReferenceRunner, scenario)
		})
		b.Run(scenario.name+"/candidate", func(b *testing.B) {
			benchmarkMapOracleCandidate(b, scenario)
		})
	}
}

func mapOracleBenchmarkRunner(b *testing.B, runner mapOracleRunner, scenario mapOracleScenario) {
	b.Helper()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		result := runner(scenario.nodes, scenario.edges, scenario.initial, scenario.liveness)
		mapOracleBenchmarkSink = result.states
		result.release()
	}
}

func benchmarkMapOracleCandidate(b *testing.B, scenario mapOracleScenario) {
	b.Helper()
	b.ReportAllocs()
	scratch := &Frame{}
	b.Cleanup(scratch.ReleaseMapStates)
	b.ResetTimer()
	for range b.N {
		mapOracleBenchmarkSink = propagateAbstractCFGMapWithOptions(scenario.nodes, scenario.edges, scenario.initial, nil, nil, AbstractCFGPropagationOptions{
			Liveness: scenario.liveness, Scratch: scratch, Hooks: EmptyCFGHooks{},
		})
		scratch.Reset()
	}
}

var mapOracleBenchmarkSink []flowvalue.Env

func FuzzLeasedMapPropagationMatchesReference(f *testing.F) {
	for _, seed := range [][]byte{{0}, {1, 2, 3}, {4, 1, 7, 2, 9}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		nodes, edges, initial := mapOracleFuzzCFG(data)
		liveness := BuildAbstractLiveness(nodes, edges, initial)
		reference := mapOraclePropagateReference(nodes, edges, initial, liveness)
		scratch := &Frame{}
		candidate := propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, AbstractCFGPropagationOptions{
			Liveness: liveness, Scratch: scratch, Hooks: EmptyCFGHooks{},
		})
		defer scratch.ReleaseMapStates()
		assertMapOracleEqual(t, reference, candidate)
		assertMapOracleIndependent(t, candidate)
	})
}

func mapOracleFuzzCFG(data []byte) ([]Node, []flowgraph.EdgeSet, flowvalue.Env) {
	if len(data) == 0 {
		data = []byte{0}
	}
	n := min(10, len(data)+2)
	nodes := make([]Node, n)
	edges := make([]flowgraph.EdgeSet, n)
	initial := flowvalue.Env{}
	for i := range n {
		value := data[i%len(data)]
		name := "V" + string(rune('A'+i%4))
		initial[name] = flowvalue.Interval(0, int(value%5)+1)
		nodes[i] = mapOracleFuzzNode(name, value)
		if i+1 < n {
			edges[i].Add(i + 1)
		}
		if value&1 != 0 && i > 0 {
			edges[i].Add(int(value) % i)
		} else if value&2 != 0 && i+2 < n {
			edges[i].Add(i + 2)
		}
	}
	return nodes, edges, initial
}

func mapOracleFuzzNode(name string, value byte) Node {
	source := "PRINTV " + name
	switch value % 4 {
	case 0:
		source = name + " = 1"
	case 1:
		source = name + "++"
	case 2:
		source = "IF " + name + " < 3"
	}
	return stateBackendNode(source)
}

type mapOracleScenario struct {
	name     string
	nodes    []Node
	edges    []flowgraph.EdgeSet
	initial  flowvalue.Env
	liveness *AbstractLiveness
}

func mapOracleScenarios() []mapOracleScenario {
	const assignY = "Y = X + 1"
	const printY = "PRINTV Y"
	return []mapOracleScenario{
		newMapOracleScenario("linear", nil, "X = 1", assignY, printY),
		newMapOracleScenario("diamond", flowvalue.Env{"FLAG": flowvalue.Interval(0, 1)}, "X = 0", "IF FLAG", "X = 1", "ELSE", "X = 2", "ENDIF", assignY, printY),
		newMapOracleScenario("backedge", nil, "X = 0", "WHILE X < 3", "X++", "WEND", assignY, printY),
	}
}

func newMapOracleScenario(name string, initial flowvalue.Env, lines ...string) mapOracleScenario {
	nodes, edges, skip := stateBackendCompile(lines)
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	return mapOracleScenario{name: name, nodes: nodes, edges: edges, initial: initial, liveness: BuildAbstractLiveness(nodes, edges, initial)}
}
