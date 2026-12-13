package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func benchmarkFunctionPostFixture() (flowcall.SummaryControlFlow, []flowvalue.Env, map[string]int, map[string]refElementTarget, map[string]bool, map[string]bool) {
	const nodes = 4096
	flow := flowcall.SummaryControlFlow{Nodes: make([]flowcall.SummaryControlFlowNode, nodes)}
	states := make([]flowvalue.Env, nodes)
	for index := range flow.Nodes {
		flow.Nodes[index].Returns = index%17 == 0
		states[index] = flowvalue.Env{
			"REF": flowvalue.Constant(index % 7), "$ARRAY:REF:1": flowvalue.Constant(index % 3),
			"GLOBAL": flowvalue.Constant(index % 11), "$STATE:MAP:item": flowvalue.Constant(index % 5),
		}
	}
	flow.Nodes[nodes-1].Returns = false
	return flow, states,
		map[string]int{"REF": 0},
		map[string]refElementTarget{"$ARRAY:REF:1": {index: 0, suffix: ":1"}},
		map[string]bool{"GLOBAL": true}, map[string]bool{"$STATE:MAP:item": true}
}

var (
	benchmarkPostSink  functionPostValues
	benchmarkValueSink flowvalue.Value
)

func BenchmarkFunctionPostValuesDuplicateReturnScan(b *testing.B) {
	flow, states, refs, refElements, globals, resources := benchmarkFunctionPostFixture()
	b.ReportAllocs()
	for b.Loop() {
		post := joinFunctionPostValues(flow, states, refs, refElements, globals, resources)
		returns := functionReturnStates(flow, states)
		value, _ := (returnStateJoiner{states: returns}).Value("GLOBAL")
		benchmarkPostSink, benchmarkValueSink = post, value
	}
}

func BenchmarkFunctionPostValuesSharedReturnScan(b *testing.B) {
	flow, states, refs, refElements, globals, resources := benchmarkFunctionPostFixture()
	b.ReportAllocs()
	for b.Loop() {
		returns := functionReturnStates(flow, states)
		post := joinFunctionPostValuesFromStates(returns, refs, refElements, globals, resources)
		value, _ := (returnStateJoiner{states: returns}).Value("GLOBAL")
		benchmarkPostSink, benchmarkValueSink = post, value
	}
}
