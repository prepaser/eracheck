package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestDeadExpressionBuiltinInvocationDoesNotInvalidateResults(t *testing.T) {
	node := testCFGNode(`VALUE = 0 && HTML_SUBSTRING("new", 2)`)
	ir := CfgNodeIR(node)
	invocation := flowcall.SummaryInvocation{Target: "HTML_SUBSTRING", BuiltinEffect: contracts.EffectEngine, BuiltinTransfer: contracts.BuiltinTransferResults}
	invocation.Args = []string{`"new"`, "2"}
	filtered := floweval.EvaluatedSummaryInvocations(ir, []flowcall.SummaryInvocation{invocation})
	if len(filtered) != 0 {
		t.Fatalf("dead HTML_SUBSTRING invocation was retained: %#v", filtered)
	}
	initial := flowvalue.Env{"RESULTS": flowvalue.StringConstant("old"), "RESULT": flowvalue.Constant(7)}
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
	if !floweval.ApplyInvocationEffects(ir, floweval.FactStateView{State: &facts, Interner: interner}, nil, []flowcall.SummaryInvocation{invocation}, nil, false, false, CfgNodeSyntaxPolicy(node)) {
		t.Fatal("dead builtin invocation was not handled by FactID transfer")
	}
	if got := facts.Materialize(interner); !flowvalue.EqualEnv(got, initial) {
		t.Fatalf("dead builtin changed FactID state: %#v", got)
	}
}
