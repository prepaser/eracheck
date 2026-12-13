package cfg

import (
	"fmt"
	"reflect"
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

var livenessSeedSink [][]uint64

const (
	livenessTestFunctionFact = "$FUNC:KEEP"
	livenessTestArrayFact    = "$ARRAY:DEAD:0"
)

func TestLivenessSeedHandlesEmptyAndLargeCFG(t *testing.T) {
	if live := livenessSeed(nil, map[string]int{"X": 0}); len(live) != 0 {
		t.Fatalf("empty liveness = %#v", live)
	}

	const nodeCount = 4096
	nodes := make([]Node, nodeCount)
	live := livenessSeed(nodes, livenessTestIndex(131))
	if len(live) != nodeCount {
		t.Fatalf("rows = %d, want %d", len(live), nodeCount)
	}
	for i, row := range live {
		if len(row) != 3 || cap(row) != 3 {
			t.Fatalf("row %d shape = len %d cap %d", i, len(row), cap(row))
		}
	}
	live[0][0] = 1
	live[nodeCount-1][1] = 2
	if live[1][0] != 0 || live[nodeCount-2][1] != 0 {
		t.Fatal("liveness rows overlap")
	}
	edges := make([]flowgraph.EdgeSet, nodeCount)
	for i := 0; i+1 < nodeCount; i++ {
		edges[i].Add(i + 1)
	}
	want := referenceLivenessSeed(nodes, livenessTestIndex(131))
	want[0][0] = 1
	want[nodeCount-1][1] = 2
	propagateLiveness(live, edges)
	propagateLiveness(want, edges)
	if !reflect.DeepEqual(live, want) {
		t.Fatal("large CFG propagation differs from reference storage")
	}
}

func TestContiguousLivenessMatchesReferencePropagationAndPruning(t *testing.T) {
	index := livenessTestIndex(131)
	nodes := make([]Node, 0, 4)
	for _, source := range []string{"IF X", "PRINTV Y", "PRINTV Z", "PRINTL done"} {
		nodes = append(nodes, stateBackendNode(source))
	}
	edges := make([]flowgraph.EdgeSet, len(nodes))
	edges[0].Add(1)
	edges[0].Add(2)
	edges[1].Add(3)
	edges[2].Add(3)

	got := livenessSeed(nodes, index)
	want := referenceLivenessSeed(nodes, index)
	propagateLiveness(got, edges)
	propagateLiveness(want, edges)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("propagated liveness = %#v, want %#v", got, want)
	}

	liveness := &AbstractLiveness{index: index, live: got}
	values := flowvalue.Env{
		"X": flowvalue.Constant(1), "Y": flowvalue.Constant(2), "Z": flowvalue.Constant(3),
		"DEAD": flowvalue.Constant(4), livenessTestFunctionFact: flowvalue.Constant(5),
		livenessTestArrayFact: flowvalue.Constant(6),
	}
	pruned := flowvalue.CloneEnv(values)
	pruneAbstractEnv(pruned, liveness, 1)
	if _, ok := pruned["X"]; ok {
		t.Fatalf("prune retained dead X: %#v", pruned)
	}
	for _, name := range []string{"Y", livenessTestFunctionFact} {
		if _, ok := pruned[name]; !ok {
			t.Fatalf("prune dropped %s: %#v", name, pruned)
		}
	}

	cloned := cloneEdgeLiveAbstractEnv(values, liveness, 1, 3)
	if _, ok := cloned["X"]; ok {
		t.Fatalf("edge clone retained dead X: %#v", cloned)
	}
	for _, name := range []string{"Y", livenessTestFunctionFact} {
		if _, ok := cloned[name]; !ok {
			t.Fatalf("edge clone dropped %s: %#v", name, cloned)
		}
	}
}

func TestLivenessSeedAllocationDoesNotScalePerNode(t *testing.T) {
	nodes := make([]Node, 4096)
	index := map[string]int{"X": 0}
	allocs := testing.AllocsPerRun(10, func() {
		livenessSeedSink = livenessSeed(nodes, index)
	})
	if allocs > 4 {
		t.Fatalf("liveness seed allocations = %.0f, want <= 4", allocs)
	}
}

func BenchmarkLivenessSeedLarge(b *testing.B) {
	nodes := make([]Node, 4096)
	index := livenessTestIndex(131)
	b.ReportAllocs()
	for b.Loop() {
		livenessSeedSink = livenessSeed(nodes, index)
	}
}

func livenessTestIndex(size int) map[string]int {
	index := make(map[string]int, size)
	for i := range size {
		name := fmt.Sprintf("V%d", i)
		switch i {
		case 0:
			name = "X"
		case 64:
			name = "Y"
		case 129:
			name = "Z"
		case 130:
			name = "DEAD"
		}
		index[name] = i
	}
	return index
}

func referenceLivenessSeed(nodes []Node, index map[string]int) [][]uint64 {
	words := (len(index) + 63) / 64
	live := make([][]uint64, len(nodes))
	for i := range live {
		live[i] = make([]uint64, words)
		forEachNodeSymbol(nodes[i], func(word string) {
			setLiveBit(live[i], index, flowir.Key(word))
		})
		if floweval.MutatesCharacterState(nodes[i].Command()) || CharacterSlotCommandUsesAbstractState(nodes[i].Command()) {
			setLiveBit(live[i], index, "CHARANUM")
		}
	}
	return live
}

func TestAbstractLivenessDropsFactsAfterLastUse(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"X = 1", "IF X", "Y = 2", "PRINTV Y"})
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	states := stateBackendMap(nodes, edges, nil, liveness, "")
	if _, ok := states[2]["X"]; ok {
		t.Fatalf("X survives its last use: %#v", states[2])
	}
	if value := states[3]["Y"]; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("Y at use = %#v", value)
	}
}

func TestAbstractLivenessKeepsLoopCarriedFacts(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{"X = 0", "WHILE X < 2", "X++", "WEND"})
	ApplyLoopTransfers(nodes, edges)
	_ = skip
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	i := liveness.index["X"]
	if liveness.live[2][i/64]&(uint64(1)<<(i%64)) == 0 {
		t.Fatal("loop-carried X is not live")
	}
}

func TestAbstractLivenessPreservesEveryLinearFutureUse(t *testing.T) {
	for definitions := 1; definitions <= 24; definitions++ {
		for use := 0; use < definitions; use++ {
			t.Run(fmt.Sprintf("%d/%d", definitions, use), func(t *testing.T) {
				sources := make([]string, 0, definitions+1)
				for i := 0; i < definitions; i++ {
					sources = append(sources, fmt.Sprintf("V%d = %d", i, i+1))
				}
				sources = append(sources, fmt.Sprintf("PRINTV V%d", use))
				nodes, edges, _ := stateBackendCompile(sources)
				liveness := BuildAbstractLiveness(nodes, edges, nil)
				states := stateBackendMap(nodes, edges, nil, liveness, "")
				value := states[definitions][fmt.Sprintf("V%d", use)]
				if !value.IsConstant() || value.Min != use+1 {
					t.Fatalf("future value = %#v, state = %#v", value, states[definitions])
				}
			})
		}
	}
}

func TestLiveCloneKeepsCurrentConditionAndImmutableFacts(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"IF X && Y", "PRINTV Z", "PRINTL done"})
	values := flowvalue.Env{
		"X": flowvalue.Constant(1), "Y": flowvalue.Constant(1), "Z": flowvalue.Constant(2),
		"DEAD": flowvalue.Constant(3), "$FUNC:F": flowvalue.Constant(4),
		"$STATE:MAP:item": flowvalue.Constant(1), livenessTestArrayFact: flowvalue.Constant(5),
	}
	liveness := BuildAbstractLiveness(nodes, edges, values)
	cloned := cloneEdgeLiveAbstractEnv(values, liveness, 0, 1)
	for _, name := range []string{"X", "Y", "Z", "$FUNC:F", "$STATE:MAP:item"} {
		if _, ok := cloned[name]; !ok {
			t.Errorf("live clone dropped %s: %#v", name, cloned)
		}
	}
	for _, name := range []string{"DEAD", livenessTestArrayFact} {
		if _, ok := cloned[name]; ok {
			t.Errorf("live clone retained %s: %#v", name, cloned)
		}
	}
}

func TestLiveEdgeOwnershipTracksActualClone(t *testing.T) {
	values := flowvalue.Env{"X": flowvalue.Interval(0, 1)}
	linear, edges, _ := stateBackendCompile([]string{"PRINTL value", "PRINTV X"})
	liveness := BuildAbstractLiveness(linear, edges, values)
	if _, _, owned := refineEdgeLiveOwned(linear, 0, 1, values, liveness); owned {
		t.Fatal("unrefined edge claimed ownership of its input")
	}
	conditional, edges, _ := stateBackendCompile([]string{"IF X > 0", "PRINTV X"})
	liveness = BuildAbstractLiveness(conditional, edges, values)
	if _, _, owned := refineEdgeLiveOwned(conditional, 0, 1, values, liveness); !owned {
		t.Fatal("refined edge did not report its cloned state")
	}
}

func TestMapPropagationDoesNotAliasUnrefinedSuccessors(t *testing.T) {
	nodes, _, _ := stateBackendCompile([]string{"X = 1", "PRINTV X", "X = 2", "PRINTL merge"})
	edges := make([]flowgraph.EdgeSet, len(nodes))
	edges[0].Add(1)
	edges[0].Add(2)
	edges[2].Add(3)
	edges[3].Add(1)
	states := stateBackendMap(nodes, edges, nil, nil, "")
	if value := states[1]["X"]; value.Min != 1 || value.Max != 2 {
		t.Fatalf("joined successor = %#v", value)
	}
	if value := states[2]["X"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("independent successor was mutated through an alias: %#v", value)
	}
}

func TestJoinEnvKeepsLeftValueSemanticsWhenRightIsSmaller(t *testing.T) {
	ref := flowir.ExprRef{Arena: flowir.NewExprArena(), ID: 1}
	leftValue := flowvalue.Interval(0, 1)
	leftValue.Expression = ref
	left := flowvalue.Env{"X": leftValue, "Y": flowvalue.Constant(2), "Z": flowvalue.Constant(3)}
	right := flowvalue.Env{"X": flowvalue.Interval(1, 2)}
	joined := flowvalue.JoinEnv(left, right)
	if len(joined) != 1 || joined["X"].Min != 0 || joined["X"].Max != 2 || joined["X"].Expression != ref {
		t.Fatalf("join = %#v", joined)
	}
}
