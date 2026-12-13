package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryDetailedNestedCallPreservesState(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("CALLEE")
	function := SummaryFunction{Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}}}
	environment := summaryDetailedValues{
		globals:     map[string]value.Value{"KEEP": Constant(1)},
		refElements: map[int]map[string]value.Value{0: {":1": Constant(2)}},
	}
	transferSummaryDetailedCallList(
		[]SummaryCall{{Target: "CALLEE"}},
		summaryOperation{assignment: summaryAssignmentOp{valid: true}},
		[]summaryExprRef{target}, function, nil, &environment,
		map[string]summaryState{"CALLEE": {}},
	)
	if environment.globals["KEEP"] != Constant(1) || environment.refElements[0][":1"] != Constant(2) {
		t.Fatalf("nested call discarded unrelated state: %#v", environment)
	}
}

func TestSummaryDetailedDirectCallPreservesUnrelatedState(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("CALLEE")
	actual, _ := expressions.parse("OUT")
	function := SummaryFunction{
		Parameters: []string{"OUT"}, RefParameters: []bool{true},
		Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
	}
	environment := summaryDetailedValues{
		globals:     map[string]value.Value{"KEEP": Constant(1)},
		refElements: map[int]map[string]value.Value{1: {":2": Constant(3)}},
	}
	transferSummaryDetailedOperationCalls(
		0, summaryOperation{command: "CALL", target: "CALLEE"},
		[]summaryExprRef{target, actual}, function, nil, &environment,
		map[string]summaryState{
			"CALLEE": {
				refElements:     map[int]map[string]value.Value{0: {":1": Constant(7)}},
				refElementKnown: map[int]map[string]bool{0: {":1": true}},
			},
		},
	)
	if environment.globals["KEEP"] != Constant(1) || environment.refElements[1][":2"] != Constant(3) {
		t.Fatalf("direct call discarded unrelated state: %#v", environment)
	}
	if environment.refElements[0][":1"] != Constant(7) {
		t.Fatalf("direct call lost REF post-state: %#v", environment)
	}
}

func TestSummaryDetailedGlobalRefElementUsesArrayNamespace(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("CALLEE")
	actual, _ := expressions.parse("TABLE")
	function := SummaryFunction{Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}}}
	environment := summaryDetailedValues{globals: map[string]value.Value{}}
	transferSummaryDetailedOperationCalls(
		0, summaryOperation{command: "CALL", target: "CALLEE"},
		[]summaryExprRef{target, actual}, function, map[string]bool{"TABLE": true}, &environment,
		map[string]summaryState{
			"CALLEE": {
				refElements:     map[int]map[string]value.Value{0: {":1": Constant(7)}},
				refElementKnown: map[int]map[string]bool{0: {":1": true}},
			},
		},
	)
	if environment.globals[summaryArrayPrefix+"TABLE:1"] != Constant(7) {
		t.Fatalf("global REF post-state used scalar namespace: %#v", environment.globals)
	}
	if _, exists := environment.globals["TABLE:1"]; exists {
		t.Fatalf("global REF post-state leaked into scalar namespace: %#v", environment.globals)
	}
}

func TestSummaryDetailedUnknownCallRemainsBarrier(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("UNKNOWN")
	environment := summaryDetailedValues{
		globals:     map[string]value.Value{"KEEP": Constant(1)},
		refElements: map[int]map[string]value.Value{0: {":1": Constant(2)}},
	}
	transferSummaryDetailedCallList(
		[]SummaryCall{{Target: "UNKNOWN"}},
		summaryOperation{command: "CALL", target: "UNKNOWN"},
		[]summaryExprRef{target}, SummaryFunction{}, nil, &environment, nil,
	)
	if len(environment.globals) != 0 || len(environment.refElements) != 0 {
		t.Fatalf("unknown call retained detailed state: %#v", environment)
	}
}

func TestSummaryDetailedNestedEagerCallUpdatesGlobalsBeforeMutation(t *testing.T) {
	expressions := newSummaryExpressionCache()
	makeOperand := func(source string) summaryExprRef {
		expression, ok := expressions.parse(source)
		if !ok {
			t.Fatalf("parse %q", source)
		}
		return expression
	}
	callee := summaryState{
		writes:       1,
		globalKnown:  map[string]bool{"Y": true},
		globalValues: map[string]value.Value{"Y": Constant(1)},
	}
	states := map[string]summaryState{"M": callee}
	globals := map[string]bool{"A": true, "B": true, "X": true, "Y": true}
	for _, test := range []struct {
		command  string
		operands []string
	}{
		{"VARSET", []string{"A", "M()"}},
		{"SETBIT", []string{"X", "M()"}},
		{"SWAP", []string{"A:0", "M()"}},
	} {
		t.Run(test.command, func(t *testing.T) {
			op := summaryOperation{command: test.command}
			operands := make([]summaryExprRef, len(test.operands))
			for i, source := range test.operands {
				operands[i] = makeOperand(source)
			}
			environment := summaryDetailedValues{globals: map[string]value.Value{"Y": Constant(0)}}
			transferSummaryDetailedCallList([]SummaryCall{{Target: "M"}}, op, operands, SummaryFunction{}, globals, &environment, states)
			transferSummaryDetailedOperation(op, operands, SummaryFunction{}, globals, &environment, states)
			if environment.globals["Y"] != Constant(1) {
				t.Fatalf("nested call state was lost: %#v", environment.globals)
			}
		})
	}
}

func TestSummaryPostTransferRunsNestedEagerCallBeforeOperation(t *testing.T) {
	function := SummaryFunction{
		Name:  "MAIN",
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "VARSET A,M()", Command: "VARSET"}}},
		Calls: map[int][]SummaryCall{0: {{Target: "M"}}},
		GlobalDeclarations: []proofsource.GlobalDeclaration{{
			Identity: "GLOBAL.ERH:1", Source: "#DIM Y", SHA256: proofsource.TextDigest("#DIM Y"),
		}},
	}
	states := map[string]summaryState{"M": {
		writes:       1,
		globalKnown:  map[string]bool{"Y": true},
		globalValues: map[string]value.Value{"Y": Constant(1)},
	}}
	program := compileSummaryProgram(function, states, newSummaryExpressionCache())
	context := summaryPostContext{
		function: function, program: program, states: states,
		globals: map[string]bool{"Y": true}, detailed: true,
	}
	out := transferSummaryPostValue(0, context, summaryPostValues{
		detailed: summaryDetailedValues{globals: map[string]value.Value{"Y": Constant(0)}},
	})
	if out.detailed.globals["Y"] != Constant(1) {
		t.Fatalf("nested eager call post-state = %#v", out.detailed.globals)
	}
}

func TestSummaryDetailedMultipleNestedCallsInvalidateWithoutReordering(t *testing.T) {
	expressions := newSummaryExpressionCache()
	op := summaryOperation{command: "VARSET"}
	operands := make([]summaryExprRef, 2)
	for index, source := range []string{"A", "M(N())"} {
		parsed, ok := expressions.parse(source)
		if !ok {
			t.Fatalf("parse %q", source)
		}
		operands[index] = parsed
	}
	states := map[string]summaryState{
		"M": {writes: 1, globalKnown: map[string]bool{"Y": true}, globalValues: map[string]value.Value{"Y": Constant(1)}},
		"N": {writes: 1, globalKnown: map[string]bool{"Y": true}, globalValues: map[string]value.Value{"Y": Constant(2)}},
	}
	environment := summaryDetailedValues{globals: map[string]value.Value{"Y": Constant(0)}}
	transferSummaryDetailedCallList(
		[]SummaryCall{{Target: "M"}, {Target: "N"}}, op, operands,
		SummaryFunction{}, map[string]bool{"Y": true}, &environment, states,
	)
	if len(environment.globals) != 0 {
		t.Fatalf("multiple nested calls retained ordered post-state: %#v", environment.globals)
	}
}

func TestSummaryDetailedDirectCallInvalidatesMultipleNestedCalls(t *testing.T) {
	states := map[string]summaryState{
		"F": {},
		"M": {writes: 1, globalKnown: map[string]bool{"Y": true}, globalValues: map[string]value.Value{"Y": Constant(1)}},
		"N": {writes: 1, globalKnown: map[string]bool{"Y": true}, globalValues: map[string]value.Value{"Y": Constant(2)}},
	}
	environment := summaryDetailedValues{globals: map[string]value.Value{"Y": Constant(0)}}
	transferSummaryDetailedCallList(
		[]SummaryCall{{Target: "F"}, {Target: "M"}, {Target: "N"}},
		summaryOperation{source: "CALL F(M(N()))", command: "CALL", target: "F"}, nil,
		SummaryFunction{}, map[string]bool{"Y": true}, &environment, states,
	)
	if len(environment.globals) != 0 {
		t.Fatalf("multiple nested direct-call effects retained ordered post-state: %#v", environment.globals)
	}
}
