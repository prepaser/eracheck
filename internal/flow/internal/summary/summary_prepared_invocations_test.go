package summary

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestPreparedSummaryInvocationsMatchShortCircuitTransfer(t *testing.T) {
	at := flowir.Location{File: "test.erb", Line: 1, Column: 1}
	source := summaryTestSource(at.File, []string{`VALUE = 0 && STRLENS(HTML_SUBSTRING("new", 2))`})
	ir := source.Line(0)
	invocation := flowcall.SummaryInvocation{
		Target:        "HTML_SUBSTRING",
		BuiltinEffect: contracts.EffectEngine, BuiltinTransfer: contracts.BuiltinTransferResults,
		Args: []string{`"new"`, "2"},
	}
	node := flowcall.SummaryControlFlowNode{Source: 0}
	flow := flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{node}}
	plan := functionSemanticPlan{flow: flow, source: source}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {invocation}}
	prepareSummaryInvocationViews(&plan, invocations)

	execution := summaryFlowExecution{
		functionSemanticPlan: plan,
		invocations:          invocations, effects: map[string]flowcall.Summary{},
	}
	initial := flowvalue.Env{"RESULTS": flowvalue.StringConstant("old"), "RESULT": flowvalue.Constant(7)}
	got, _ := executeSummaryFact(&execution, 0, node, initial)
	transfer := floweval.StateTransfer{Plan: flowexecution.Compile(ir), Statement: ir, Effects: execution.effects, Invocations: floweval.SummaryNodeInvocations(node, source, invocations), HadInvocations: true, CallNames: ir.CachedCallNames(), Cached: true, InvocationsPrepared: true}
	direct, _ := transfer.ApplyMap(initial, false, ir.NamePolicy(), nil)
	if !reflect.DeepEqual(got, direct) {
		t.Fatalf("prepared invocation transfer differs: got %#v, want %#v", got, direct)
	}
	if value := got["VALUE"]; !value.IsConstant() || value.Min != 0 {
		t.Fatalf("short-circuit result = %#v, want 0", value)
	}
	if got["RESULTS"].Text != "old" || !got["RESULT"].IsConstant() || got["RESULT"].Min != 7 {
		t.Fatalf("skipped HTML call changed its outputs: %#v", got)
	}
}

func TestPreparedSummaryInvocationsKeepUnrecordedLiveCallConservative(t *testing.T) {
	at := flowir.Location{File: "test.erb", Line: 1, Column: 1}
	source := summaryTestSource(at.File, []string{`VALUE = UNKNOWN() + (0 && STRLENS(HTML_SUBSTRING("new", 2)))`})
	invocation := flowcall.SummaryInvocation{
		Target: "HTML_SUBSTRING", BuiltinEffect: contracts.EffectEngine,
		BuiltinTransfer: contracts.BuiltinTransferResults, Args: []string{`"new"`, "2"},
	}
	node := flowcall.SummaryControlFlowNode{Source: 0}
	flow := flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{node}}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {invocation}}
	plan := functionSemanticPlan{flow: flow, source: source}
	prepareSummaryInvocationViews(&plan, invocations)
	execution := summaryFlowExecution{functionSemanticPlan: plan, invocations: invocations}
	out, _ := executeSummaryFact(&execution, 0, node, flowvalue.Env{"RESULTS": flowvalue.StringConstant("old")})
	if _, ok := out["RESULTS"]; ok {
		t.Fatalf("unrecorded live call preserved a stale result: %#v", out)
	}
}

func TestSummaryCaseMutationUsesSelectedValue(t *testing.T) {
	source := summaryTestSource("test.erb", []string{"SELECTCASE 0", "CASE USER_I++, USER_J++"})
	node := flowcall.SummaryControlFlowNode{Source: 1}
	plan := functionSemanticPlan{source: source}
	execution := summaryFlowExecution{functionSemanticPlan: plan}
	out, outcome := executeSummaryFact(&execution, -1, node, flowvalue.Env{"USER_I": flowvalue.Constant(0), "USER_J": flowvalue.Constant(0)})
	if outcome.Stops() || !out["USER_I"].IsConstant() || out["USER_I"].Min != 1 || !out["USER_J"].IsConstant() || out["USER_J"].Min != 0 {
		t.Fatalf("outcome = %+v, state = %#v", outcome, out)
	}
}
