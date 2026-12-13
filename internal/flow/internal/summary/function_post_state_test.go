package summary

import (
	"reflect"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestJoinFunctionPostValuesFromStatesParity(t *testing.T) {
	flow := flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{{Returns: true}, {}, {Returns: true}, {}}}
	states := []flowvalue.Env{
		{"REF": flowvalue.Constant(1), "$ARRAY:REF:1": flowvalue.Constant(2), "GLOBAL": flowvalue.Constant(3), "$STATE:MAP:item": flowvalue.Constant(4)},
		nil,
		{"REF": flowvalue.Constant(2), "$ARRAY:REF:1": flowvalue.Constant(2), "GLOBAL": flowvalue.Constant(5), "$STATE:MAP:item": flowvalue.Constant(4)},
		{"REF": flowvalue.Constant(2), "$ARRAY:REF:1": flowvalue.Constant(2), "GLOBAL": flowvalue.Constant(5), "$STATE:MAP:item": flowvalue.Constant(4)},
	}
	refs := map[string]int{"REF": 0}
	refElements := map[string]refElementTarget{"$ARRAY:REF:1": {index: 0, suffix: ":1"}}
	globals := map[string]bool{"GLOBAL": true}
	resources := map[string]bool{"$STATE:MAP:item": true}

	want := joinFunctionPostValues(flow, states, refs, refElements, globals, resources)
	returns := functionReturnStates(flow, states)
	got := joinFunctionPostValuesFromStates(returns, refs, refElements, globals, resources)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shared return states = %#v, wrapper = %#v", got, want)
	}
	var accumulator summaryPostAccumulator
	targets := summaryPostValueTargets{refs: refs, refElements: refElements, globals: globals, resources: resources}
	for _, state := range returns {
		accumulator.Add(state, targets)
	}
	streamed := functionPostValues{
		globals: accumulator.Globals(globals), resources: accumulator.Globals(resources),
		refs: accumulator.Refs(refs), refElements: accumulator.RefElements(refElements),
	}
	if !reflect.DeepEqual(streamed, want) {
		t.Fatalf("streamed return join = %#v, want %#v", streamed, want)
	}
	if value := got.refs[0]; value != flowvalue.JoinValue(flowvalue.Constant(1), flowvalue.Constant(2)) {
		t.Fatalf("mixed REF post-state = %#v, want 1..2", value)
	}
	if value := got.globals["GLOBAL"]; value != flowvalue.JoinValue(flowvalue.Constant(3), flowvalue.Constant(5)) {
		t.Fatalf("mixed global post-state = %#v, want 3..5", value)
	}
}

func TestJoinFunctionPostValuesFromStatesRejectsMissingPathFacts(t *testing.T) {
	flow := flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{{Returns: true}, {}}}
	states := []flowvalue.Env{{"GLOBAL": flowvalue.Constant(1)}, {}}
	post := joinFunctionPostValuesFromStates(functionReturnStates(flow, states), nil, nil, map[string]bool{"GLOBAL": true}, nil)
	if _, ok := post.globals["GLOBAL"]; ok {
		t.Fatalf("global fact survived a return path without the fact: %#v", post.globals)
	}
}
