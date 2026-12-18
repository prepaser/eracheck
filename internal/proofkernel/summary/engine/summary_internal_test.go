package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"reflect"
	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryGlobalBase(t *testing.T) {
	for source, want := range map[string]string{
		"$ARRAY:G:1": "G", "$ARRAY:G": "G", "G:1": "G", "G": "G",
	} {
		if got := summaryGlobalBase(source); got != want {
			t.Errorf("summaryGlobalBase(%q) = %q", source, got)
		}
	}
}

func TestUnknownSummaryCallsInvalidateOnlyRefActuals(t *testing.T) {
	function := SummaryFunction{Parameters: []string{"A", "B"}, RefParameters: []bool{true, false}}
	expressions := newSummaryExpressionCache()
	environment := map[int]value2.Value{0: Constant(1), 1: Constant(2)}
	a, _ := expressions.parse("A")
	b, _ := expressions.parse("B")
	invalidateUnknownSummaryActuals([]summaryExprRef{a, b}, function, environment)
	if _, ok := environment[0]; ok || environment[1] != Constant(2) {
		t.Fatalf("typed invalidation = %#v", environment)
	}
}

func TestSummaryRefCallTransfer(t *testing.T) {
	function := SummaryFunction{Parameters: []string{"OUT"}, RefParameters: []bool{true}}
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("CALLEE")
	actual, _ := expressions.parse("OUT")
	op := summaryOperation{command: "CALL", target: "CALLEE"}
	states := map[string]summaryState{
		"CALLEE": {
			summaryParameterMetadata: summaryParameterMetadata{refParameters: []bool{true}},
			refKnown:                 map[int]bool{0: true},
			refValues:                map[int]value2.Value{0: Constant(9)},
		},
	}
	environment := map[int]value2.Value{0: Constant(1)}
	transferSummaryRefOperationCalls(op, []summaryExprRef{target, actual}, function, states, environment)
	if environment[0] != Constant(9) {
		t.Fatalf("call transfer = %#v", environment)
	}
	op.target = "UNKNOWN"
	transferSummaryRefOperationCalls(op, []summaryExprRef{target, actual}, function, states, environment)
	if _, ok := environment[0]; ok {
		t.Fatalf("unknown call retained REF value: %#v", environment)
	}
	formTarget, _ := expressions.parse("SET")
	formActual, _ := expressions.parse("OUT")
	environment[0] = Constant(1)
	transferSummaryRefOperationCalls(summaryOperation{
		source: "CALLFORM SET,OUT", command: "CALLFORM", target: "SET",
	}, []summaryExprRef{formTarget, formActual}, function, map[string]summaryState{
		"SET": states["CALLEE"],
	}, environment)
	if environment[0] != Constant(9) {
		t.Fatalf("literal FORM call transfer = %#v", environment)
	}
	environment[0] = Constant(1)
	transferSummaryRefOperationCalls(summaryOperation{
		source: "CALLFORM %TARGET%,OUT", command: "CALLFORM", target: "SET",
	}, []summaryExprRef{formTarget, formActual}, function, map[string]summaryState{
		"SET": states["CALLEE"],
	}, environment)
	if _, ok := environment[0]; ok {
		t.Fatalf("unresolved FORM call retained REF value: %#v", environment)
	}
}

func TestSummaryDetailedLiteralFormCallTransfer(t *testing.T) {
	function := SummaryFunction{Parameters: []string{"OUT"}, RefParameters: []bool{true}}
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("SET")
	actual, _ := expressions.parse("OUT")
	environment := &summaryDetailedValues{
		refElements: map[int]map[string]value2.Value{}, globals: map[string]value2.Value{},
	}
	transferSummaryDetailedCallList(
		[]SummaryCall{{Target: "SET"}},
		summaryOperation{source: "CALLFORM SET,OUT", command: "CALLFORM", target: "SET"},
		[]summaryExprRef{target, actual}, function, nil, environment,
		map[string]summaryState{
			"SET": {
				refElements:     map[int]map[string]value2.Value{0: {":1": Constant(7)}},
				refElementKnown: map[int]map[string]bool{0: {":1": true}},
			},
		},
	)
	if environment.refElements[0][":1"] != Constant(7) {
		t.Fatalf("literal FORM detailed transfer = %#v", environment)
	}
}

func TestSummaryDataflowControlBoundaries(t *testing.T) {
	states := map[string]summaryState{"STOP": {mayReturn: false}, "MAYBE": {mayReturn: true}}
	tests := []struct {
		name     string
		function SummaryFunction
		want     bool
	}{
		{"fallthrough", SummaryFunction{CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "PRINTL ok"}}}}, true},
		{"return", SummaryFunction{CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}}, true},
		{"returnf nonreturn", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF STOP()"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "STOP"}}},
		}, false},
		{"returnf eager-prefix skips unevaluated call", SummaryFunction{
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF GCLEAR(-1, STOP())"}}},
		}, true},
		{"returnf eager-prefix unknown selector may return", SummaryFunction{
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF GCLEAR(ARG, STOP())"}}},
		}, true},
		{"returnf unknown short circuit may return", SummaryFunction{
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG && STOP()"}}},
		}, true},
		{"returnf eager-prefix known selector nonreturn", SummaryFunction{
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF GCLEAR(0, STOP())"}}},
		}, false},
		{"nonreturn", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL STOP"}, {Source: "PRINTL dead"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "STOP"}}},
		}, false},
		{"optional", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "TRYCALL STOP"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "STOP", Optional: true}}},
		}, true},
		{"tail-stop", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "JUMP STOP"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "STOP", Tail: true}}},
		}, false},
		{"tail-maybe", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "JUMP MAYBE"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "MAYBE", Tail: true}}},
		}, true},
		{"tail-unknown", SummaryFunction{
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "JUMP UNKNOWN"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "UNKNOWN", Tail: true}}},
		}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			compiled := Compile(test.function.CFG)
			expressions := newSummaryExpressionCache()
			flow := summaryDataflow(
				test.function, compileSummaryProgram(test.function, states, expressions), states,
				make([]bool, len(test.function.CFG.Nodes)), compiled,
			)
			if flow.mayReturn != test.want || len(flow.reachable) == 0 {
				t.Fatalf("summaryDataflow() = %v, %v", flow.mayReturn, flow.reachable)
			}
		})
	}
}

func TestSummaryDataflowCallAndReturnBoundaries(t *testing.T) {
	states := map[string]summaryState{
		"CALLEE": {
			summaryParameterMetadata: summaryParameterMetadata{refParameters: []bool{true}},
			effects:                  summaryEffectCharacter, unknown: summaryEffectMap, writes: summaryUnknownMutableWrite,
			mutations: []mutation.MutationTarget{{Kind: mutation.MutationGlobalWhole, Name: "G"}}, mayReturn: true,
			refValues: map[int]value2.Value{0: Constant(2)}, refKnown: map[int]bool{0: true},
			globalValues: map[string]value2.Value{"G": Constant(2)}, globalKnown: map[string]bool{"G": true},
		},
		"STOP": {effects: summaryEffectEngine, mayReturn: false},
	}
	for _, function := range []SummaryFunction{
		{
			Name: "MAIN", Header: "@MAIN(OUT)", Parameters: []string{"OUT"}, RefParameters: []bool{true},
			Declarations: []string{summaryRefArg},
			Calls:        map[int][]SummaryCall{1: {{Target: "CALLEE"}}},
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "G = 1"},
				{Source: "CALL CALLEE(OUT)"},
				{Source: "OUT:1 = 3"},
				{Source: "RETURNF OUT"},
			}},
			GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G")},
		},
		{
			Name: "BOUNDARY", Header: "@BOUNDARY",
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "CALL STOP"},
				{Source: "RESULT = 1"},
				{Source: "RETURNF 3"},
			}},
		},
	} {
		t.Run(function.Name, func(t *testing.T) {
			if function.Name == "MAIN" {
				expressions := newSummaryExpressionCache()
				program := compileSummaryProgram(function, states, expressions)
				flow := summaryDataflow(function, program, states, nil, Compile(function.CFG))
				if flow.refKnown[0] || flow.globalKnown["G"] || flow.expression.valid() ||
					!flow.refElementKnown[0][":1"] || flow.refElements[0][":1"] != Constant(3) {
					t.Fatalf("alias write retained pre-write facts: %#v", flow)
				}
				return
			}
			assertUnifiedSummaryDataflowParity(t, function, states)
		})
	}
}

func assertUnifiedSummaryDataflowParity(t *testing.T, function SummaryFunction, states map[string]summaryState) {
	t.Helper()
	expressions := newSummaryExpressionCache()
	program := compileSummaryProgram(function, states, expressions)
	compiled := Compile(function.CFG)
	got := summaryDataflow(function, program, states, make([]bool, len(function.CFG.Nodes)), compiled)
	want := referenceSummaryDataflow(function, program, states, make([]bool, len(function.CFG.Nodes)), compiled, expressions)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unified flow differs from reference\n got: %#v\nwant: %#v", got, want)
	}
}

func TestDetailedSummaryCallTransfers(t *testing.T) {
	function := SummaryFunction{
		Parameters: []string{"OUT"}, RefParameters: []bool{true},
		Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
	}
	states := map[string]summaryState{
		"CALLEE": {
			globalKnown: map[string]bool{"G": true}, globalValues: map[string]value2.Value{"G": Constant(5)},
			refElements:     map[int]map[string]value2.Value{0: {":1": Constant(9)}},
			refElementKnown: map[int]map[string]bool{0: {":1": true}},
		},
	}
	expressions := newSummaryExpressionCache()
	want := summaryDetailedValues{
		globals:     map[string]value2.Value{"G": Constant(5), "OLD": Constant(1)},
		refElements: map[int]map[string]value2.Value{0: {":0:1": Constant(9)}},
	}
	target, _ := expressions.parse("CALLEE")
	actual, _ := expressions.parse("OUT:0")
	typed := summaryDetailedValues{globals: map[string]value2.Value{"OLD": Constant(1)}, refElements: map[int]map[string]value2.Value{}}
	transferSummaryDetailedOperationCalls(
		0, summaryOperation{command: "CALL", target: "CALLEE"}, []summaryExprRef{target, actual},
		function, map[string]bool{"G": true}, &typed, states,
	)
	if !reflect.DeepEqual(typed, want) {
		t.Fatalf("typed call transfer = %#v", typed)
	}
	function.Calls[0][0].Optional = true
	transferSummaryDetailedOperationCalls(
		0, summaryOperation{command: "CALL", target: "CALLEE"}, []summaryExprRef{target, actual},
		function, map[string]bool{"G": true}, &typed, states,
	)
	if len(typed.globals) != 0 || len(typed.refElements) != 0 {
		t.Fatalf("optional call retained state: %#v", typed)
	}
}

func TestSummaryExpressionAttachment(t *testing.T) {
	expressions := newSummaryExpressionCache()
	state := withSummaryExpression(summaryState{}, "ARG + 1", expressions)
	if !state.expression.valid() {
		t.Fatal("valid summary expression was not attached")
	}
	invalid := withSummaryExpression(summaryState{}, "ARG +", expressions)
	if invalid.expression.valid() {
		t.Fatal("malformed summary expression was attached")
	}
}

func TestDetailedSummaryIntersection(t *testing.T) {
	left := summaryDetailedValues{
		refElements: map[int]map[string]value2.Value{0: {":1": Constant(1), ":2": Constant(2)}},
		globals:     map[string]value2.Value{"G": Constant(3), "$ARRAY:A:1": Constant(4)},
	}
	right := summaryDetailedValues{
		refElements: map[int]map[string]value2.Value{0: {":1": Constant(1), ":2": Constant(9)}},
		globals:     map[string]value2.Value{"G": Constant(3)},
	}
	want := summaryDetailedValues{
		refElements: map[int]map[string]value2.Value{0: {":1": Constant(1)}},
		globals:     map[string]value2.Value{"G": Constant(3)},
	}
	got := intersectDetailedValues(left, right)
	if !reflect.DeepEqual(got, want) || !sameDetailedValues(got, want) {
		t.Fatalf("intersection = %#v", got)
	}
	clone := cloneDetailedValues(got)
	if !reflect.DeepEqual(clone, got) {
		t.Fatalf("clone = %#v", clone)
	}
	clone.globals["G"] = Constant(8)
	clone.refElements[0][":1"] = Constant(9)
	if got.globals["G"] != Constant(3) || got.refElements[0][":1"] != Constant(1) {
		t.Fatalf("clone shares original state: %#v", got)
	}
}

func TestDetailedSummaryCompoundWritesUpdateOnlyTarget(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("G")
	right, _ := expressions.parse("1")
	op := summaryOperation{assignment: summaryAssignmentOp{
		target: target, value: right, operator: "+=", valid: true,
	}}
	environment := summaryDetailedValues{globals: map[string]value2.Value{
		"G": Constant(1), "OTHER": Constant(7),
	}}
	function := SummaryFunction{Name: "F"}
	transferSummaryDetailedOperation(op, nil, function, map[string]bool{"G": true, "OTHER": true}, &environment, nil)
	if environment.globals["G"] != Constant(2) || environment.globals["OTHER"] != Constant(7) {
		t.Fatalf("compound global transfer = %#v", environment.globals)
	}
}

func TestDetailedSummaryCompoundWriteInvalidatesOnlyUnknownTarget(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("G")
	right, _ := expressions.parse("UNKNOWN")
	op := summaryOperation{assignment: summaryAssignmentOp{
		target: target, value: right, operator: "+=", valid: true,
	}}
	environment := summaryDetailedValues{globals: map[string]value2.Value{
		"G": Constant(1), "OTHER": Constant(7),
	}}
	function := SummaryFunction{Name: "F"}
	transferSummaryDetailedOperation(op, nil, function, map[string]bool{"G": true, "OTHER": true}, &environment, nil)
	if _, ok := environment.globals["G"]; ok || environment.globals["OTHER"] != Constant(7) {
		t.Fatalf("unknown compound transfer = %#v", environment.globals)
	}
}

func TestDetailedSummaryCompoundRefElementWrite(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("OUT:1")
	right, _ := expressions.parse("2")
	op := summaryOperation{assignment: summaryAssignmentOp{
		target: target, value: right, operator: "+=", valid: true,
	}}
	environment := summaryDetailedValues{refElements: map[int]map[string]value2.Value{
		0: {":1": Constant(3), ":2": Constant(8)},
	}}
	function := SummaryFunction{Name: "F", Parameters: []string{"OUT"}, RefParameters: []bool{true}}
	transferSummaryDetailedOperation(op, nil, function, nil, &environment, nil)
	if environment.refElements[0][":1"] != Constant(5) || environment.refElements[0][":2"] != Constant(8) {
		t.Fatalf("compound REF transfer = %#v", environment.refElements)
	}
}

func TestDetailedSummaryIncrementWrite(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("G")
	op := summaryOperation{command: "INC"}
	environment := summaryDetailedValues{globals: map[string]value2.Value{"G": Constant(1), "OTHER": Constant(7)}}
	function := SummaryFunction{Name: "F"}
	transferSummaryDetailedOperation(op, []summaryExprRef{target}, function, map[string]bool{"G": true, "OTHER": true}, &environment, nil)
	if environment.globals["G"] != Constant(2) || environment.globals["OTHER"] != Constant(7) {
		t.Fatalf("increment transfer = %#v", environment.globals)
	}
}

func TestSummaryEffectAndBuiltinClassification(t *testing.T) {
	for effect, want := range map[string]uint64{
		"engine": summaryEffectEngine, "character": summaryEffectCharacter,
		"engine+character": summaryEffectEngine | summaryEffectCharacter,
		"map":              summaryEffectMap, "xml": summaryEffectXML, "datatable": summaryEffectDataTable,
		"graphics": summaryEffectGraphics, "sprite": summaryEffectSprite,
	} {
		if got := summaryEffectMask(effect); got != want {
			t.Errorf("summaryEffectMask(%q) = %#x", effect, got)
		}
	}
}

func TestDetailedSummaryCompoundShiftAndStringAssignment(t *testing.T) {
	expressions := newSummaryExpressionCache()
	target, _ := expressions.parse("G")
	function := SummaryFunction{Name: "F"}
	for _, tc := range []struct {
		operator, rhs string
		initial, want value2.Value
	}{
		{"<<=", "2", Constant(5), Constant(20)},
		{">>=", "1", Constant(20), Constant(10)},
		{"'=", `"ab"`, String("old"), String("ab")},
		{"*=", "3", String("ab"), String("ababab")},
	} {
		right, _ := expressions.parse(tc.rhs)
		op := summaryOperation{assignment: summaryAssignmentOp{
			target: target, value: right, operator: tc.operator, valid: true,
		}}
		environment := summaryDetailedValues{globals: map[string]value2.Value{"G": tc.initial}}
		transferSummaryDetailedOperation(op, nil, function, map[string]bool{"G": true}, &environment, nil)
		if got := environment.globals["G"]; got != tc.want {
			t.Errorf("%s %s: got %#v, want %#v", tc.operator, tc.rhs, got, tc.want)
		}
	}
}
