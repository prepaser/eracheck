package proof

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestFunctionInvocationsPreservesNestedCallsWhenReplacingForm(t *testing.T) {
	at := flowir.Location{File: "main.erb", Line: 3, Column: 1}
	nodes := []flowcfg.Node{cfgPrivateProofNodeAt(at, "CALLFORM %TARGET%(MUTATE())")}
	base := map[flowir.Location][]flowcall.SummaryInvocation{
		at: {
			{Target: "OLD", Args: []string{"ARG"}},
			{Target: "MUTATE", Site: 1},
		},
	}
	calls := []flowcall.Call{{At: at, Target: "NEW", Args: []string{"VALUE"}}}
	got := functionInvocations(nodes, base, calls, map[string]flowcall.Summary{"NEW": {}})
	values := got[at]
	if len(values) != 2 || values[0].Target != "NEW" || values[0].Args[0] != "VALUE" || values[1].Target != "MUTATE" {
		t.Fatalf("invocations = %#v", values)
	}
}

func TestStaticCallFiltersOnlyDeadNestedInvocation(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		live             bool
	}{
		{"dead", "0 && MUTATE(1)", false},
		{"mixed", "0 && MUTATE(1) || MUTATE(1)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			line := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("RETURNF "+test.expression))
			live, dead, parsed := floweval.SummaryStatementCallPaths(line)
			if !parsed || live["MUTATE"] != test.live {
				t.Fatalf("call paths = live:%v dead:%v parsed:%v", live, dead, parsed)
			}
		})
	}
}
