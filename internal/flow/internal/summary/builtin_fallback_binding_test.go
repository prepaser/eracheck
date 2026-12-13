package summary

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestBuiltinFallbackDoesNotInvokeSameNamedProcedure(t *testing.T) {
	summaries := map[string]flowcall.Summary{"MAIN": {}, "ABS": {}, "MAP_CREATE": {}, "GETMETH": {}, "F": {}}
	refs := []flowcall.ExprRef{
		{Fn: "MAIN", Target: "ABS", Certain: true, BuiltinFallback: true, At: flowir.Location{Line: 1}},
		{Fn: "MAIN", Target: "ABS", Certain: true, At: flowir.Location{Line: 2}},
		{Fn: "MAIN", Target: "MAP_CREATE", Certain: true, BuiltinFallback: true, Args: []string{`"m"`}, At: flowir.Location{Line: 3}},
		{Fn: "MAIN", Target: "GETMETH", Certain: true, BuiltinFallback: true, Args: []string{`"F"`, "0"}, At: flowir.Location{Line: 4}},
	}
	got := ResolvedSummaryInvocations(nil, refs, summaries)
	if len(got[flowir.Location{Line: 1}]) != 0 {
		t.Fatalf("pure builtin invoked command function: %#v", got)
	}
	if at := got[flowir.Location{Line: 2}]; len(at) != 1 || at[0].Target != "ABS" {
		t.Fatalf("user method invocation lost: %#v", got)
	}
	if at := got[flowir.Location{Line: 3}]; len(at) != 1 || at[0].BuiltinEffect&contracts.EffectMap == 0 {
		t.Fatalf("builtin resource effect lost: %#v", got)
	}
	if at := got[flowir.Location{Line: 4}]; len(at) != 1 || at[0].Target != "F" || at[0].SourceTarget != "GETMETH" {
		t.Fatalf("dynamic user method invocation lost: %#v", got)
	}
	if graph := summaryCallGraph(summaries, nil, refs[:1], nil); len(graph["MAIN"]) != 0 {
		t.Fatalf("builtin created a command-function dependency: %#v", graph)
	}
	if graph := summaryCallGraph(summaries, nil, refs[3:], nil); len(graph["MAIN"]) != 1 || graph["MAIN"][0].Target != "F" {
		t.Fatalf("dynamic method dependency lost: %#v", graph)
	}
}
