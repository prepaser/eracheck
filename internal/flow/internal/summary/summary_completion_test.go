package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestSummaryCompletionDistinguishesReturnAndNonReturningCall(t *testing.T) {
	tests := []struct {
		name       string
		node       flowcall.SummaryControlFlowNode
		calls      []flowcall.SummaryInvocation
		control    execution.Control
		completion expr.Completion
	}{
		{"continue", flowcall.SummaryControlFlowNode{}, nil, execution.Continue, expr.CompletionNormal},
		{"return", flowcall.SummaryControlFlowNode{Returns: true}, nil, execution.Return, expr.CompletionNormal},
		{"call fails to return", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "STOP"}}, execution.Transfer, expr.CompletionNoReturn},
		{"optional may be absent", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "STOP", Optional: true}}, execution.Continue, expr.CompletionNormal},
		{"present optional does not return", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "STOP", Optional: true, DefinitelyPresent: true}}, execution.Transfer, expr.CompletionNoReturn},
		{"tail call returns", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "RETURNS", Tail: true}}, execution.Return, expr.CompletionNormal},
		{"tail call does not return", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "STOP", Tail: true}}, execution.Transfer, expr.CompletionNoReturn},
		{"non-returning earlier call stops before tail", flowcall.SummaryControlFlowNode{}, []flowcall.SummaryInvocation{{Target: "STOP"}, {Target: "RETURNS", Tail: true}}, execution.Transfer, expr.CompletionNoReturn},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			outcome := summaryFlowCompletion(test.node, test.calls, func(target string) bool { return target == "STOP" })
			if outcome.Control != test.control || outcome.Completion != test.completion {
				t.Fatalf("got %+v, want control=%v completion=%v", outcome, test.control, test.completion)
			}
		})
	}
}

func TestSummaryNonReturningCallKeepsUnknownEvaluationCompletion(t *testing.T) {
	at := flowir.Location{File: "test.erb", Line: 1, Column: 1}
	source := summaryTestSource(at.File, []string{"CALL STOP"})
	node := flowcall.SummaryControlFlowNode{Source: 0}
	flow := flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{node}}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {{Target: "STOP"}}}
	e := summaryFlowExecution{functionSemanticPlan: functionSemanticPlan{flow: flow, source: source}, invocations: invocations, nonReturning: func(string) bool { return true }}
	_, outcome := executeSummaryFact(&e, 0, node, flowvalue.Env{})
	if outcome.Control != execution.Transfer || outcome.Completion != expr.CompletionUnknown {
		t.Fatalf("outcome = %+v", outcome)
	}
}
