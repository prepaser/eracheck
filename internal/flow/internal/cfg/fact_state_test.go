package cfg

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestFactStateCFGParityExhaustive(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"IF X", "Y = 1", "ELSE", "Y = 2", "ENDIF", "Z = Y + 1",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	for _, initial := range []flowvalue.Env{
		{}, {"X": flowvalue.Constant(0)}, {"X": flowvalue.Constant(1)}, {"X": flowvalue.Interval(0, 1)},
	} {
		got := stateBackendFact(nodes, edges, initial, nil, "")
		want := stateBackendMap(nodes, edges, initial, nil, "")
		stateBackendEqualEnvs(t, got, want)
	}
}

func TestFactNativeCFGParityExhaustive(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"IF X >= 1", "Y = X + 1", "ELSE", "Y = 0", "ENDIF", "Y ++", "Z = Y ? Y * 2 # 3",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	if factNativeFallbacks(nodes) != flowreport.FactFallbackNone {
		t.Fatal("native fixture was rejected")
	}
	for _, initial := range []flowvalue.Env{
		{}, {"X": flowvalue.Constant(0)}, {"X": flowvalue.Constant(1)}, {"X": flowvalue.Interval(0, 2)},
	} {
		got := stateBackendFactNative(nodes, edges, initial, nil, "")
		want := stateBackendMap(nodes, edges, initial, nil, "")
		stateBackendEqualEnvs(t, got, want)
	}
}

func TestFactNativeForAndCharacterParity(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"DELALLCHARA", "ADDVOIDCHARA", "ADDCOPYCHARA 0, 0", "COPYCHARA 0, 1", "SWAPCHARA 1, 2",
		"ADDCHARA 1, 2", "DELCHARA 1", "FOR I, 1, 6, 2", "X = I", "NEXT",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	if factNativeFallbacks(nodes) != flowreport.FactFallbackNone {
		t.Fatal("native FOR/character fixture was rejected")
	}
	initial := flowvalue.Env{"CHARANUM": flowvalue.Constant(4)}
	got := stateBackendFactNative(nodes, edges, initial, nil, "")
	want := stateBackendMap(nodes, edges, initial, nil, "TEST")
	stateBackendEqualEnvs(t, got, want)
}

func TestFactNativeCompatibilityAcceptsSharedEffects(t *testing.T) {
	for _, source := range []string{"CALLFORM \"F%X%\"", "CALL F", "VARSET X, 1"} {
		nodes := []Node{stateBackendNode(source)}
		if factNativeFallbacks(nodes) != flowreport.FactFallbackNone {
			t.Fatalf("%q was rejected", source)
		}
	}
}

func TestFactNativeCompatibilityUsesCompactOperands(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN(ARG)\n#DIM X\nIF ARG\nENDIF\nSKIPDISP X\nSKIPDISP X++\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em",
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	files := result.Project.SourceView()
	file := files[0]
	lines := make([]model.FlowLine, 0, len(file.Lines))
	for _, line := range file.Lines {
		lines = append(lines, model.NewFlowLine(line.Statement, model.CFGNone))
	}
	source := &flowir.Source{Path: path, Model: flowir.NewModelStatementView(file.IR, files), Flow: model.NewFlowFile(file, lines)}
	var checked int
	for at := range source.LineCount() {
		node := Node{Source: source, SourceIndex: uint32(at)}
		want := flowreport.FactFallbackNone
		switch node.Command() {
		case "IF", "ENDIF":
		case "SKIPDISP":
			if node.Operands() == "X++" {
				want = flowreport.FactFallbackUnresolvedSource
			}
		default:
			continue
		}
		checked++
		if got := factNativeOperandFallbacks(node); got != want {
			t.Errorf("%q fallback = %v, want %v", node.Text(), got, want)
		}
	}
	if checked != 4 {
		t.Fatalf("checked %d CFG nodes, want 4", checked)
	}
}

func TestModeledBuiltinsDoNotForceFactFallback(t *testing.T) {
	for _, spec := range flowir.BuiltinSpecs() {
		if spec.CommandSupport == contracts.BuiltinModeled {
			nodes := []Node{stateBackendNode(spec.Name)}
			if got := factNativeFallbacks(nodes); got != flowreport.FactFallbackNone {
				t.Errorf("modeled command %s fallback=%d", spec.Name, got)
			}
		}
		if spec.MethodSupport == contracts.BuiltinModeled {
			nodes := []Node{stateBackendNode("X = " + spec.Name + "()")}
			if got := factNativeFallbacks(nodes); got != flowreport.FactFallbackNone {
				t.Errorf("modeled method %s fallback=%d", spec.Name, got)
			}
		}
	}
}

func TestFactStateCFGSelectionRequiresLargeMutableState(t *testing.T) {
	nodes := make([]Node, 1024)
	edges := make([]flowgraph.EdgeSet, len(nodes))
	for i := range nodes {
		nodes[i] = stateBackendNode("A = 1")
		if i < 64 {
			edges[i] = flowgraph.NewCFGEdgeSet(i+1, i+2)
		}
	}
	if scheduleAbstractCFGBackend(nodes, edges, nil).backend == flowreport.AnalysisBackendFact {
		t.Fatal("single mutable fact selected COW")
	}
	for i := range flowstate.FactPageSize {
		nodes[i] = stateBackendNode("V" + strconv.Itoa(i) + " = 1")
	}
	if scheduleAbstractCFGBackend(nodes, edges, nil).backend != flowreport.AnalysisBackendFact {
		t.Fatal("compatible large CFG did not select native COW")
	}
	nodes[0] = stateBackendNode("CALL F")
	if scheduleAbstractCFGBackend(nodes, edges, nil).backend != flowreport.AnalysisBackendFact {
		t.Fatal("shared dynamic effect rejected native COW")
	}
}

func TestFactStateCFGSelectionForWideStraightLine(t *testing.T) {
	nodes := make([]Node, 2048)
	edges := make([]flowgraph.EdgeSet, len(nodes))
	for i := range nodes {
		nodes[i] = stateBackendNode("V" + strconv.Itoa(i) + " = 1")
		edges[i] = flowgraph.NewCFGEdgeSet(i + 1)
	}
	if scheduleAbstractCFGBackend(nodes, edges, nil).backend != flowreport.AnalysisBackendFact {
		t.Fatal("wide straight-line CFG did not select COW")
	}
}

func TestFactStatePruningTracksNewInternedFacts(t *testing.T) {
	liveness := &AbstractLiveness{index: map[string]int{"A": 0, "B": 1}, live: [][]uint64{{1}, {2}}}
	interner := flowstate.NewFactInterner()
	state := flowstate.FactStateFromEnv(interner, flowvalue.Env{"A": flowvalue.Constant(1), "B": flowvalue.Constant(2)}, flowstate.FactState{})
	var pruner factPruner
	pruner.prune(&state, flowstate.FactState{}, interner, liveness, -1, 0)
	if _, ok := state.Get(interner.Ids["A"]); !ok {
		t.Fatal("pruning removed live A")
	}
	if _, ok := state.Get(interner.Ids["B"]); ok {
		t.Fatal("pruning retained dead B")
	}
	previous := state.Clone()
	alias := interner.Intern("$ARRAY:B:0")
	state.Set(alias, flowvalue.Constant(3))
	pruner.prune(&state, previous, interner, liveness, 0, 1)
	if _, ok := state.Get(interner.Ids["A"]); ok {
		t.Fatal("pruning retained dead A")
	}
	if value, ok := state.Get(alias); !ok || value != flowvalue.Constant(3) {
		t.Fatalf("live B alias = %#v, %v", value, ok)
	}
}

func FuzzFactNativeExpressionParity(f *testing.F) {
	f.Add("X\n", int64(-46), int64(-149))
	f.Add("X\u00a0", int64(-46), int64(-149))
	f.Add("A>A&&0", int64(88), int64(-198))
	f.Add("X + Y * 2", int64(1), int64(2))
	f.Add("X ? Y # 3", int64(0), int64(4))
	f.Add("TABLE:0 + X", int64(-1), int64(5))
	f.Fuzz(func(t *testing.T, source string, x, y int64) {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		operand := flowir.NewOperandIRIn(arena, source)
		if !ok || !factOperandSupported(operand) {
			return
		}
		env := flowvalue.Env{
			"X": flowvalue.Constant(int(x)), "Y": flowvalue.Constant(int(y)), "$ARRAY:TABLE:0": flowvalue.Constant(7),
		}
		interner := flowstate.NewFactInterner()
		state := flowstate.FactStateFromEnv(interner, env, flowstate.FactState{})
		got := evalAbstractFact(arena, id, floweval.FactStateView{State: &state, Interner: interner})
		want := floweval.EvalAbstractID(arena, id, env)
		if got != want {
			t.Fatalf("%q: got %#v, want %#v", source, got, want)
		}
	})
}
