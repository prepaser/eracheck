package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSkipOutputTransferAcrossBackends(t *testing.T) {
	for _, test := range []struct {
		source   string
		min, max int
	}{
		{"SKIPDISP 0", 1, 1},
		{"SKIPDISP 1", 0, 0},
		{"SKIPDISP ARG", 0, 1},
	} {
		t.Run(test.source, func(t *testing.T) {
			nodes, edges, _ := stateBackendCompile([]string{test.source, "PRINTV ABS(++USER_X)", "SKIPDISP 0", "PRINTV USER_X"})
			initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
			skip, _, _ := PropagateSkipDisplay(nodes, edges, initial)
			options := AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}, SkipDisplay: skip}
			for name, run := range map[string]func([]Node, []flowgraph.EdgeSet, flowvalue.Env, AbstractCFGPropagationOptions) []flowvalue.Env{
				"map": func(n []Node, e []flowgraph.EdgeSet, v flowvalue.Env, o AbstractCFGPropagationOptions) []flowvalue.Env {
					return propagateAbstractCFGMapWithOptions(n, e, v, nil, nil, o)
				},
				"fact": func(n []Node, e []flowgraph.EdgeSet, v flowvalue.Env, o AbstractCFGPropagationOptions) []flowvalue.Env {
					return propagateAbstractCFGFactWithOptions(n, e, v, nil, nil, o)
				},
				"native": func(n []Node, e []flowgraph.EdgeSet, v flowvalue.Env, o AbstractCFGPropagationOptions) []flowvalue.Env {
					return propagateAbstractCFGFactNativeTableWithOptions(n, e, v, nil, nil, o).Borrowed()
				},
				"small": func(n []Node, e []flowgraph.EdgeSet, v flowvalue.Env, o AbstractCFGPropagationOptions) []flowvalue.Env {
					return propagateAbstractCFGSmallTableWithOptions(n, e, v, nil, nil, o).Borrowed()
				},
				"overlay": func(n []Node, e []flowgraph.EdgeSet, v flowvalue.Env, o AbstractCFGPropagationOptions) []flowvalue.Env {
					return propagateAbstractCFGOverlayTableWithOptions(n, e, v, nil, nil, o).Borrowed()
				},
			} {
				t.Run(name, func(t *testing.T) {
					states := run(nodes, edges, initial, options)
					value, ok := states[3]["USER_X"]
					if !ok || !value.Known() || value.Min != test.min || value.Max != test.max {
						t.Fatalf("USER_X = %#v, present=%v; want %d..%d", value, ok, test.min, test.max)
					}
				})
			}
		})
	}
}

func TestSkippedOutputConstructionWidensMutableFacts(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"SKIPDISP 1", `PRINTV GETNUM(ITEMPRICE,"KEY",++USER_X)`, "SKIPDISP 0", "PRINTV USER_X"})
	initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
	skip, _, _ := PropagateSkipDisplay(nodes, edges, initial)
	states := propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}, SkipDisplay: skip})
	if value, ok := states[3]["USER_X"]; ok && value.IsConstant() {
		t.Fatalf("construction-time mutation retained an exact fact: %#v", value)
	}
}
