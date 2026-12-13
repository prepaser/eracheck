package summary

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestDynamicNamedSettersWidenFunctionMutationSummaries(t *testing.T) {
	want := flowcall.UnknownWriteGlobals | flowcall.UnknownWriteReferences | flowcall.UnknownWriteArrayElements
	for _, command := range []string{"SETVAR", "VARSETEX"} {
		t.Run(command+" command", func(t *testing.T) {
			var summary flowcall.Summary
			collectDirectEffects(
				&summary,
				flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(command+` "VALUE", 1`)),
				summaryContext{engine: "emuera-em"},
				nil,
			)
			if summary.UnknownWrites != want {
				t.Fatalf("unknown writes = %#x, want %#x", summary.UnknownWrites, want)
			}

			var wrapper flowcall.Summary
			mergeInvocationEffects(&wrapper, summary, flowcall.SummaryInvocation{}, summaryContext{}, nil)
			if wrapper.UnknownWrites != want {
				t.Fatalf("wrapper unknown writes = %#x, want %#x", wrapper.UnknownWrites, want)
			}
			wrapper.Certified |= flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects |
				flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint
			out := flowvalue.Env{"CALLER": flowvalue.Constant(1), "$ARRAY:A:0": flowvalue.Constant(2)}
			ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL SET"))
			out = floweval.TransferAbstractIRWithAuthority(
				ir, out, map[string]flowcall.Summary{"SET": wrapper},
				[]flowcall.SummaryInvocation{{Target: "SET"}}, nil, false, false, nil,
			)
			if out["CALLER"].Tracked() || out["$ARRAY:A:0"].Tracked() {
				t.Fatalf("wrapper preserved caller facts: %#v", out)
			}
		})

		t.Run(command+" method", func(t *testing.T) {
			summaries := map[string]flowcall.Summary{"SET": {}}
			markUnknownSummaryInvocationForEngine(
				summaries, "SET", command, contracts.BuiltinMethod,
				map[string]bool{command: true}, func(string) bool { return true }, "emuera-em",
			)
			if got := summaries["SET"].UnknownWrites; got != want {
				t.Fatalf("unknown writes = %#x, want %#x", got, want)
			}
		})
	}
}
