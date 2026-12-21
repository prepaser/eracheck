package cfg

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func shadowCompile(sources []string) ([]Node, []flowgraph.EdgeSet, []flowgraph.EdgeSet) {
	return stateBackendCompile(sources)
}

func TestAbstractStateShadowParity(t *testing.T) {
	nodes, edges, skip := shadowCompile([]string{
		"DELALLCHARA", "ADDVOIDCHARA", "X = 1", "IF X", "Y = X + 1", "ELSE", "Y = 0", "ENDIF",
		"FOR I, 1, 5", "Z = I", "NEXT",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	if err := shadowAbstractCFG(nodes, edges, flowvalue.Env{"CHARANUM": flowvalue.Constant(3)}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRepeatStateBackendParity(t *testing.T) {
	for _, bound := range []string{"-1", "0", "1"} {
		t.Run(bound, func(t *testing.T) {
			nodes, edges, skip := shadowCompile([]string{"USER_N = " + bound, "USER_V = 0", "REPEAT USER_N", "USER_V = 1", "REND", "PRINTV USER_V"})
			ApplySIFEdges(nodes, edges, skip)
			ApplyLoopTransfers(nodes, edges)
			liveness := BuildAbstractLiveness(nodes, edges, nil)
			if err := shadowAbstractCFG(nodes, edges, nil, liveness); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAbstractStateShadowCallResourceAndBuiltinParity(t *testing.T) {
	raw := []Node{
		testCFGNode(`MAP_CREATE "A"`),
		testCFGNode(`X = MAP_EXIST("A")`),
		testCFGNodeAt("CALL F, X", 3),
		testCFGNode("SETBIT X, 1"),
		testCFGNode(`MAP_RELEASE "A"`),
	}
	compiled := compileFunction(raw, nil, false)
	nodes, edges, skip := compiled.Nodes, compiled.Edges, compiled.SkipEdges
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	effects := map[string]flowcall.Summary{"F": {Globals: map[string]bool{"G": true}}}
	at := flowir.Location{File: "test.erb", Line: 3}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {{Target: "F"}}}
	if err := shadowAbstractCFGWithEffects(nodes, edges, flowvalue.Env{"G": flowvalue.Constant(1)}, effects, invocations, nil, "TEST"); err != nil {
		t.Fatal(err)
	}
}

func TestSmallStateShadowParity(t *testing.T) {
	nodes, edges, skip := shadowCompile([]string{"X = 0", "WHILE X < 3", "X ++", "WEND", "Y = X + 1"})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	if err := shadowSmallCFGWithEffects(nodes, edges, nil, nil, nil, liveness, ""); err != nil {
		t.Fatal(err)
	}
}

func FuzzAbstractStateShadowParity(f *testing.F) {
	f.Add(uint64(0))
	f.Add(^uint64(0))
	f.Fuzz(func(t *testing.T, bits uint64) {
		sources := make([]string, 0, 16)
		for i := 0; i < 16; i++ {
			name := string(rune('A' + i%8))
			source := name + " = 0"
			switch bits >> (i * 2) & 3 {
			case 1:
				source = name + " = " + string(rune('A'+(i+1)%8)) + " + 1"
			case 2:
				source = name + " ++"
			case 3:
				source = name + " = " + string(rune('A'+(i+2)%8)) + " ? 1 # 0"
			}
			sources = append(sources, source)
		}
		nodes, edges, skip := shadowCompile(sources)
		ApplySIFEdges(nodes, edges, skip)
		ApplyLoopTransfers(nodes, edges)
		if factNativeFallbacks(nodes) != flowreport.FactFallbackNone {
			return
		}
		if err := shadowAbstractCFG(nodes, edges, nil, nil); err != nil {
			t.Fatal(err)
		}
	})
}
