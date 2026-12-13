package proof

import (
	"reflect"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestCFGNodeStorageReuseKeepsFunctionConditionsIsolated(t *testing.T) {
	source := cfgPrivateSource([]string{
		"@FIRST", "#DIM X", "X = 0", "IF X", "PRINTL disabled", "ENDIF", "RETURN",
		"@SECOND", "#DIM X", "X = 1", "IF X", "PRINTL enabled", "ENDIF", "RETURN",
	})
	metrics := &flowreport.Metrics{}
	result := &WorkResult{Metrics: metrics}
	calls := []flowcall.Call{}
	stream := newCFGStream(CfgStreamConfig{
		Result: result, Path: source.Path, Source: source, Functions: map[string]flowir.Function{},
		Summaries: flowvalue.Env{}, SymbolFacts: flowvalue.Env{}, Available: map[string]bool{}, Calls: &calls,
		DeadLines: map[flowir.Location]bool{}, Effects: map[string]flowcall.Summary{}, Invocations: map[flowir.Location][]flowcall.SummaryInvocation{},
		Scratch: &flowcfg.Frame{}, ClosedProfile: true, Metrics: metrics, Report: true,
	})
	for index := 0; index < source.LineCount(); index++ {
		stream.Consume(index, source.Line(index))
	}
	stream.Finish()
	conditions := map[int]string{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			conditions[diagnostic.Line] = diagnostic.Message
		}
	}
	want := map[int]string{4: "condition is provably false from abstract data flow", 11: "condition is provably true from abstract data flow"}
	if !reflect.DeepEqual(conditions, want) {
		t.Fatalf("ERA200 conditions = %v, diagnostics = %#v", conditions, result.Diagnostics)
	}
}
