package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

var summaryCopyBenchmarkSink flowvalue.Env

func BenchmarkSummaryInertTransfer(b *testing.B) {
	source := summaryTestSource("test.erb", []string{"ELSE"})
	ir := source.Line(0)
	node := flowcall.SummaryControlFlowNode{Source: 0}
	execution := summaryMapExecution{summaryFlowExecution: &summaryFlowExecution{functionSemanticPlan: functionSemanticPlan{source: source, flow: flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{node}}}}}
	input := make(flowvalue.Env, 16)
	for i := 0; i < 16; i++ {
		input[string(rune('A'+i))] = flowvalue.Constant(i)
	}

	b.Run("fastpath", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			summaryCopyBenchmarkSink = execution.Transfer(node, input)
		}
	})
	b.Run("copy-reference", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			summaryCopyBenchmarkSink = floweval.TransferAbstractIRWithAuthority(ir, input, nil, nil, nil, false, false, nil)
		}
	})
}

func BenchmarkSummaryStableJoin(b *testing.B) {
	left := make(flowvalue.Env, 16)
	for i := 0; i < 16; i++ {
		left[string(rune('A'+i))] = flowvalue.Interval(i, i+2)
	}
	right := flowvalue.CloneEnv(left)

	b.Run("preflight", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if flowvalue.JoinEnvChanges(left, right) {
				summaryCopyBenchmarkSink = flowvalue.JoinEnv(left, right)
			}
		}
	})
	b.Run("join-reference", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			joined := flowvalue.JoinEnv(left, right)
			_ = flowvalue.EqualEnv(left, joined)
			summaryCopyBenchmarkSink = joined
		}
	})
}
