package eval

import (
	"strconv"
	"strings"
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type aggregateTestReader struct {
	values      flowvalue.Env
	declaration flowcertificate.AggregateArrayDeclaration
}

func (r aggregateTestReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := r.values[key.Name]
	return value, ok
}

func (r aggregateTestReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r.values {
		if !yield(flowstate.NewFactKey(name), value) {
			return
		}
	}
}

func (r aggregateTestReader) AggregateArrayDeclaration(name string) (flowcertificate.AggregateArrayDeclaration, bool) {
	return r.declaration, strings.EqualFold(strings.TrimSpace(r.declaration.Name), strings.TrimSpace(name))
}

func aggregateCall(source string) abstractCallIR {
	arena, id, ok := flowir.ParseScratchExpr(source)
	if !ok {
		panic("aggregate expression did not parse")
	}
	node := arena.NodeAt(id)
	return abstractCallIR{arena: &arena, id: id, name: arena.SymbolValue(node.Symbol()), args: arena.ArgSpan(node.Left, node.Count)}
}

func aggregateState(values flowvalue.Env, size int) Context {
	return Context{Reader: aggregateTestReader{
		values: values, declaration: flowcertificate.AggregateArrayDeclaration{
			Name: "A", Source: "#DIM A," + strconv.Itoa(size), File: "MAIN.ERB", Digest: "digest",
			Dimensions: []int{size},
		},
	}}
}

func aggregateStateFor(values flowvalue.Env, source string, dimensions []int, characterData bool) Context {
	return Context{Reader: aggregateTestReader{
		values: values, declaration: flowcertificate.AggregateArrayDeclaration{
			Name: "A", Source: source, File: "MAIN.ERB", Digest: "digest",
			Dimensions: dimensions, CharacterData: characterData,
		},
	}}
}

func aggregateTestFacts(values ...int) flowvalue.Env {
	result := flowvalue.Env{}
	for index, value := range values {
		result["$ARRAY:A:"+strconv.Itoa(index)] = flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractSymbolProof, "A")
	}
	return result
}

func TestAbstractAggregateBuiltinEvaluatesAuthenticatedRange(t *testing.T) {
	state := aggregateState(aggregateTestFacts(1, 2, 3), 3)
	for _, test := range []struct {
		source string
		want   int
	}{
		{"SUMARRAY(A, 0, 3)", 6},
		{"MAXARRAY(A, 0, 3)", 3},
		{"MINARRAY(A, 0, 3)", 1},
	} {
		value, ok := evalAbstractAggregateBuiltin(aggregateCall(test.source), Context{Reader: state.Reader})
		if !ok || !value.IsConstant() || value.Min != test.want {
			t.Fatalf("%s = %#v, %v; want %d", test.source, value, ok, test.want)
		}
	}
}

func TestAbstractAggregateBuiltinKeepsUnsafeCasesUnknown(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		state  Context
	}{
		{"missing", "SUMARRAY(A, 0, 3)", aggregateState(aggregateTestFacts(1, 2), 3)},
		{"empty min", "MINARRAY(A, 1, 1)", aggregateState(aggregateTestFacts(1, 2, 3), 3)},
		{"empty max", "MAXARRAY(A, 1, 1)", aggregateState(aggregateTestFacts(1, 2, 3), 3)},
		{"multidimensional selector", "SUMARRAY(A:0, 0, 1)", aggregateState(aggregateTestFacts(1, 2, 3), 3)},
		{"multidimensional maximum", "MAXARRAY(A:0, 0, 1)", aggregateStateFor(flowvalue.Env{
			"$ARRAY:A:0:0": flowvalue.Constant(1), "$ARRAY:A:0:1": flowvalue.Constant(2),
		}, "#DIM A,1,2", []int{1, 2}, false)},
	} {
		value, ok := evalAbstractAggregateBuiltin(aggregateCall(test.source), test.state)
		if ok || value.Tracked() {
			t.Fatalf("%s (%s) = %#v, %v; want unknown", test.name, test.source, value, ok)
		}
	}
	value, ok := evalAbstractAggregateBuiltin(aggregateCall("SUMARRAY(A, 1, 1)"), aggregateState(aggregateTestFacts(1, 2, 3), 3))
	if !ok || !value.IsConstant() || value.Min != 0 {
		t.Fatalf("empty sum = %#v, %v; want exact zero", value, ok)
	}
	for _, source := range []string{"SUMARRAY(A)", "SUMARRAY(A, 0)"} {
		value, ok := evalAbstractAggregateBuiltin(aggregateCall(source), aggregateState(aggregateTestFacts(1, 2, 3), 3))
		if !ok || !value.IsConstant() || value.Min != 6 {
			t.Fatalf("%s = %#v, %v; want declaration-bounded result", source, value, ok)
		}
	}
}

func TestAbstractAggregateBuiltinReducesLastAxisAndCharacterAxis(t *testing.T) {
	for _, test := range []struct {
		source string
		state  Context
		want   int
	}{
		{
			source: "SUMARRAY(A:1, 0, 2)",
			state: aggregateStateFor(flowvalue.Env{
				"$ARRAY:A:1:0": flowvalue.Constant(4), "$ARRAY:A:1:1": flowvalue.Constant(5),
			}, "#DIM A,2,2", []int{2, 2}, false),
			want: 9,
		},
		{
			source: "SUMARRAY(A:1:0, 0, 2)",
			state: aggregateStateFor(flowvalue.Env{
				"$ARRAY:A:1:0:0": flowvalue.Constant(7), "$ARRAY:A:1:0:1": flowvalue.Constant(8),
			}, "#DIM A,2,1,2", []int{2, 1, 2}, false),
			want: 15,
		},
		{
			source: "SUMCARRAY(A:0:1, 0, 3)",
			state: aggregateStateFor(flowvalue.Env{
				"CHARANUM":     flowvalue.Constant(3),
				"$ARRAY:A:0:1": flowvalue.Constant(1), "$ARRAY:A:1:1": flowvalue.Constant(2), "$ARRAY:A:2:1": flowvalue.Constant(3),
			}, "#DIM CHARADATA A,2", []int{2}, true),
			want: 6,
		},
	} {
		value, ok := evalAbstractAggregateBuiltin(aggregateCall(test.source), test.state)
		if !ok || !value.IsConstant() || value.Min != test.want {
			t.Fatalf("%s = %#v, %v; want %d", test.source, value, ok, test.want)
		}
	}
}

func TestCharacterAggregateShapeMatchesRuntimeRanks(t *testing.T) {
	declaration := flowcertificate.AggregateArrayDeclaration{CharacterData: true, Dimensions: []int{2, 2}}
	sum, axis, ok := flowcertificate.AggregateOperationForFlow("SUMCARRAY")
	if !ok || flowcertificate.AggregateShapeSupported(sum, axis, declaration) {
		t.Fatal("rank-two SUMCARRAY shape accepted")
	}
	for _, name := range []string{"MAXCARRAY", "MINCARRAY"} {
		kind, axis, ok := flowcertificate.AggregateOperationForFlow(name)
		if !ok || flowcertificate.AggregateShapeSupported(kind, axis, declaration) {
			t.Fatalf("rank-two character aggregate kind %s accepted", name)
		}
	}
	state := aggregateStateFor(flowvalue.Env{
		"CHARANUM":       flowvalue.Constant(3),
		"$ARRAY:A:0:1:0": flowvalue.Constant(1), "$ARRAY:A:1:1:0": flowvalue.Constant(2), "$ARRAY:A:2:1:0": flowvalue.Constant(3),
	}, "#DIM CHARADATA A,2,2", []int{2, 2}, true)
	if value, ok := evalAbstractAggregateBuiltin(aggregateCall("SUMCARRAY(A:0:1:0, 0, 3)"), state); ok || value.Tracked() {
		t.Fatalf("rank-two SUMCARRAY = %#v, %v; want unknown", value, ok)
	}
}

func TestAbstractCharacterAggregateUnknownWithoutCharacterCountOrExactCoordinate(t *testing.T) {
	declaration := "#DIM CHARADATA A,2"
	base := flowvalue.Env{
		"$ARRAY:A:0:1": flowvalue.Constant(1), "$ARRAY:A:1:1": flowvalue.Constant(2),
	}
	for _, facts := range []flowvalue.Env{
		base,
		{"CHARANUM": flowvalue.Constant(2), "$ARRAY:A:0:1": flowvalue.Constant(1)},
	} {
		state := aggregateStateFor(facts, declaration, []int{2}, true)
		if value, ok := evalAbstractAggregateBuiltin(aggregateCall("SUMCARRAY(A:0:1)"), state); ok || value.Tracked() {
			t.Fatalf("aggregate without exact character range = %#v, %v", value, ok)
		}
	}
}

func TestEmptyCharacterAggregateRetainsCountDependencies(t *testing.T) {
	count := flowvalue.WithAbstractDependency(flowvalue.Constant(2), flowvalue.AbstractSymbolProof, "CHARA_COUNT_ORIGIN")
	state := aggregateStateFor(flowvalue.Env{"CHARANUM": count}, "#DIM CHARADATA A,2", []int{2}, true)
	for _, source := range []string{
		"SUMCARRAY(A:0:1, 0, 0)",
		"SUMARRAY(A:0, 0, 0)",
	} {
		value, ok := evalAbstractAggregateBuiltin(aggregateCall(source), state)
		if !ok || !value.IsConstant() || value.Min != 0 || value.Dependencies != "CHARANUM\x1fCHARA_COUNT_ORIGIN" {
			t.Fatalf("%s = %#v, %v; want exact zero depending on character count origin", source, value, ok)
		}
	}
}

func TestAbstractAggregateBuiltinRejectsOverflow(t *testing.T) {
	max := int(^uint(0) >> 1)
	value, ok := evalAbstractAggregateBuiltin(aggregateCall("SUMARRAY(A, 0, 2)"), aggregateState(aggregateTestFacts(max, 1), 2))
	if ok || value.Tracked() {
		t.Fatalf("overflow = %#v, %v; want unknown", value, ok)
	}
}
