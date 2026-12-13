package cfg

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestInputStateUsesRuntimeOperands(t *testing.T) {
	for _, test := range []struct {
		statement string
		want      int
	}{
		{`INPUT 0,0,++USER_X`, 0},
		{`TINPUT 10,0,0,"",0,++USER_X`, 0},
		{`TINPUT 10,0,0,"",++USER_X`, 1},
	} {
		t.Run(test.statement, func(t *testing.T) {
			nodes, edges, _ := stateBackendCompile([]string{test.statement, "PRINTV USER_X"})
			initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
			states := propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}})
			if value, ok := states[1]["USER_X"]; !ok || !value.IsConstant() || value.Min != test.want {
				t.Fatalf("USER_X = %#v, present=%v; want %d", value, ok, test.want)
			}
		})
	}
}

func TestInputStateWidensPossiblyRepeatedArguments(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{`TINPUT 10,0,0,"",++USER_X,0`, "PRINTV USER_X"})
	initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
	states := propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}})
	if value, ok := states[1]["USER_X"]; ok && value.IsConstant() {
		t.Fatalf("USER_X is exact after an optionally repeated argument: %#v", value)
	}
}
