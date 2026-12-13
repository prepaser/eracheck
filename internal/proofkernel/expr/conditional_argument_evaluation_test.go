package expr

import (
	"reflect"
	"testing"
)

func TestConditionalBuiltinArgumentEvaluation(t *testing.T) {
	valueAt := func(values []Value) func(int) (Value, bool) {
		return func(index int) (Value, bool) {
			if index < 0 || index >= len(values) {
				return Unknown(), false
			}
			return values[index], values[index].Tracked()
		}
	}
	for _, test := range []struct {
		label  string
		name   string
		index  int
		values []Value
		want   ArgumentEvaluation
	}{
		{"empty EncodeToUni", "ENCODETOUNI", 1, []Value{String(""), Constant(1)}, ArgumentSkipped},
		{"nonempty EncodeToUni", "ENCODETOUNI", 1, []Value{String("x"), Constant(1)}, ArgumentMustEvaluate},
		{"unknown EncodeToUni", "ENCODETOUNI", 1, []Value{Unknown(), Constant(1)}, ArgumentMayEvaluate},
		{"mismatched integer Allsames", "ALLSAMES", 2, []Value{Constant(1), Constant(2), Constant(1)}, ArgumentSkipped},
		{"matching integer Allsames", "ALLSAMES", 2, []Value{Constant(1), Constant(1), Constant(1)}, ArgumentMustEvaluate},
		{"unknown first Allsames", "ALLSAMES", 1, []Value{Unknown(), Constant(1)}, ArgumentMustEvaluate},
		{"overlapping integer Allsames", "ALLSAMES", 2, []Value{Interval(1, 2), Interval(2, 3), Constant(1)}, ArgumentMayEvaluate},
		{"disjoint integer Allsames", "ALLSAMES", 2, []Value{Interval(1, 2), Interval(3, 4), Constant(1)}, ArgumentSkipped},
		{"mismatched string Allsames", "ALLSAMES", 2, []Value{String("x"), String("y"), String("x")}, ArgumentSkipped},
	} {
		t.Run(test.label, func(t *testing.T) {
			context := ArgumentEvaluationContext{ValueAt: valueAt(test.values)}
			if got := BuiltinArgumentEvaluation(test.name, test.index, len(test.values), context); got != test.want {
				t.Fatalf("evaluation = %v, want %v", got, test.want)
			}
		})
	}
}

func TestEvaluatedCallArgumentsHonorConditionalBuiltinExit(t *testing.T) {
	for _, test := range []struct {
		name   string
		values []Value
		want   []uint32
	}{
		{"ENCODETOUNI", []Value{String(""), Constant(2)}, []uint32{1}},
		{"ALLSAMES", []Value{Constant(1), Constant(2), Constant(3)}, []uint32{1, 2}},
		{"ALLSAMES", []Value{Constant(1), Constant(1), Constant(3)}, []uint32{1, 2, 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []ExprNode{{}}
			args := make([]uint32, len(test.values))
			for index, value := range test.values {
				args[index] = uint32(index + 1)
				node := ExprNode{Provenance: LiteralProvenance, Value: value}
				if value.Kind == StringValue {
					node.Kind, node.Symbol = ExprString, value.Text
				} else {
					node.Kind = ExprInteger
				}
				nodes = append(nodes, node)
			}
			node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: test.name, First: 0, Count: uint32(len(args))}
			nodes = append(nodes, node)
			certificate := ExprCertificate{Nodes: nodes, Args: args, Root: uint32(len(nodes) - 1), UseVerifierContracts: true}
			got := evaluatedCallArguments(certificate, node, args)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("evaluated arguments = %v, want %v", got, test.want)
			}
			if got := expressionCallEvaluationArguments(certificate, node, args); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("scanned arguments = %v, want %v", got, test.want)
			}
		})
	}
}

func TestEvaluatedCallArgumentsSkipIdentifierOutputs(t *testing.T) {
	for _, test := range []struct {
		name  string
		nodes []ExprNode
		want  []uint32
	}{
		{"REGEXPMATCH", []ExprNode{{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text"}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "pattern"}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_COUNT", Value: Constant(0), Auth: "count", Present: true}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_OUT", Value: Unknown()}}, []uint32{1, 2}},
		{"ENUMFUNCWITH", []ExprNode{{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "keyword"}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_OUT", Value: Unknown()}}, []uint32{1}},
		{"ENUMFILES", []ExprNode{{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "dir"}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "*"}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_OUT", Value: Unknown()}}, []uint32{1}},
		{"DT_COLUMN_NAMES", []ExprNode{{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "table"}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_OUT", Value: Unknown()}}, []uint32{1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := append([]ExprNode{{}}, test.nodes...)
			args := make([]uint32, len(test.nodes))
			for index := range args {
				args[index] = uint32(index + 1)
			}
			node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: test.name, First: 0, Count: uint32(len(args))}
			certificate := ExprCertificate{Nodes: append(nodes, node), Args: args, Root: uint32(len(nodes)), UseVerifierContracts: true, Facts: factMap{"USER_COUNT": {Value: Constant(0), Auth: "count"}}}
			if got := evaluatedCallArguments(certificate, node, args); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("evaluated arguments = %v, want %v", got, test.want)
			}
		})
	}

	nodes := []ExprNode{{}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text"}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "pattern"}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_OUT", Value: Unknown()}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}}
	args := []uint32{1, 2, 3, 4}
	node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "REPLACE", First: 0, Count: 4}
	certificate := ExprCertificate{Nodes: append(nodes, node), Args: args, Root: uint32(len(nodes)), UseVerifierContracts: true}
	if got, want := evaluatedCallArguments(certificate, node, args), []uint32{1, 4, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mode 1 evaluated arguments = %v, want %v", got, want)
	}
}

func TestArrayMSortExArgumentOrder(t *testing.T) {
	for _, test := range []struct {
		name   string
		first  ExprNode
		length Value
		want   []uint32
	}{
		{"zero length", ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "name", Value: String("name")}, Constant(0), []uint32{3, 4}},
		{"positive length", ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "name", Value: String("name")}, Constant(1), []uint32{3, 4, 1}},
		{"reference", ExprNode{Kind: ExprArray, Symbol: "A"}, Constant(1), []uint32{3, 4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []ExprNode{{}, test.first, {Kind: ExprArray, Symbol: "NAMES"}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: test.length}}
			args := []uint32{1, 2, 3, 4}
			node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ARRAYMSORTEX", Count: 4}
			c := ExprCertificate{Nodes: append(nodes, node), Args: args, Root: 5, UseVerifierContracts: true}
			if got := evaluatedCallArguments(c, node, args); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("evaluated = %v, want %v", got, test.want)
			}
			if got := expressionCallEvaluationArguments(c, node, args); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("scanned = %v, want %v", got, test.want)
			}
		})
	}
}

func TestArrayMSortExScansOptionsBeforeName(t *testing.T) {
	nodes := []ExprNode{
		{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(0), Auth: "x", Present: true},
		{Kind: ExprUnary, Symbol: "++", Left: 1},
		{Kind: ExprArray, Symbol: "NAMES"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "TOSTR", First: 0, Count: 1},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ARRAYMSORTEX", First: 1, Count: 4},
	}
	c := ExprCertificate{Nodes: nodes, Args: []uint32{1, 5, 3, 2, 4}, Root: 6, Facts: factMap{"X": {Value: Constant(0), Auth: "x"}}, UseVerifierContracts: true}
	if !expressionHasMutableFactAfterStatefulCall(c) {
		t.Fatal("name read after option mutation was not detected")
	}
}

func TestDefinitelyInvalidRegexFrontier(t *testing.T) {
	for _, pattern := range []string{"[", "(", `\`, "[abc", "a)", "((a)"} {
		if !regexDefinitelyInvalid(pattern) {
			t.Errorf("%q not recognized", pattern)
		}
	}
	for _, pattern := range []string{"x", "[a-z]", `\[`, "[]a]", "(?=x)", "(x)"} {
		if regexDefinitelyInvalid(pattern) {
			t.Errorf("%q incorrectly rejected", pattern)
		}
	}
}
