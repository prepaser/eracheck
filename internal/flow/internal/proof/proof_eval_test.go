package proof

import (
	"slices"
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func proofEvaluatedCallArguments(certificate flowcertificate.Certificate, node flowcertificate.ProofCertificateNode) []uint32 {
	end := int(node.First) + int(node.Count)
	if end > len(certificate.Args) {
		return nil
	}
	kernel := flowcertificate.KernelProofCertificate(certificate)
	root := kernel.Nodes[kernel.Root]
	return pkexpr.EvaluatedCallArguments(kernel, root, certificate.Args[int(node.First):end])
}

func TestProofEvaluatorHandlesShortCircuitAndConditionalPaths(t *testing.T) {
	values := abstractEnv{"X": constant(0), "Y": constant(2)}
	tests := map[string]abstractValue{
		"X && 1 / X":     constant(0),
		"Y || 1 / X":     constant(1),
		"X ? 1 / X # Y":  constant(2),
		"!(X != 0)":      constant(1),
		"(Y >= 2) && !X": constant(1),
	}
	for source, want := range tests {
		operand := newOperandIR(source)
		state := mapStateView{values: values}
		for name, got := range map[string]flowvalue.Value{
			"oracle": proofEvalID(operand.arena, operand.expression, state),
			"flow":   floweval.EvalAbstractReaderID(operand.arena, operand.expression, state),
		} {
			if !flowvalue.SameProofValue(got, want) {
				t.Errorf("%s %s = %#v, want %#v", name, source, got, want)
			}
		}
	}
}

func TestProofEvaluatorReplaysFunctionAndResourceFacts(t *testing.T) {
	values := abstractEnv{"$FUNC:KNOWN": constant(1), "$STATE:MAP:item": constant(0), flowvalue.AbstractEmueraEMProfileFact: constant(1)}
	state := proofSummaryStateView{values: values, authority: *testReturnAuthority(t, "KNOWN", nil, "1", constant(1))}
	for source, want := range map[string]abstractValue{
		"!KNOWN()":          constant(0),
		`MAP_EXIST("item")`: constant(0),
	} {
		operand := newOperandIR(source)
		for name, got := range map[string]flowvalue.Value{
			"oracle": proofEvalID(operand.arena, operand.expression, state),
			"flow":   floweval.EvalAbstractReaderID(operand.arena, operand.expression, state),
		} {
			if !flowvalue.SameProofValue(got, want) {
				t.Errorf("%s %s = %#v, want %#v", name, source, got, want)
			}
		}
	}
}

func TestProofEvaluatorCallFactBoundaries(t *testing.T) {
	state := proofSummaryStateView{values: abstractEnv{
		"$DISABLED:OFF":                       constant(1),
		"$FUNC:KNOWN":                         constant(7),
		"$SUMMARY:PLUSONE":                    proofSummaryValue("USER_P + 1", "USER_P"),
		"$CONTEXT:FUNCTION":                   stringConstant("MAIN"),
		"$STATE:MAP:present":                  constant(1),
		"$STATE:MAP:missing":                  constant(0),
		"$STATE:XML:document":                 constant(1),
		flowvalue.AbstractEmueraEMProfileFact: constant(1),
	}, authority: testSummaryAuthorities(
		testReturnAuthority(t, "KNOWN", nil, "7", constant(7)),
		testReturnAuthority(t, "PLUSONE", []string{"USER_P"}, "USER_P + 1", unknown()),
	)}
	tests := map[string]abstractValue{
		"OFF()":                   unknown(),
		"KNOWN()":                 constant(7),
		"PLUSONE(2)":              constant(3),
		"GETDOINGFUNCTION()":      stringConstant("MAIN"),
		`MAP_EXIST("present")`:    constant(1),
		`MAP_EXIST("unknown")`:    interval(0, 1),
		`MAP_CREATE("missing")`:   constant(1),
		`MAP_CREATE("unknown")`:   interval(0, 1),
		`MAP_RELEASE("present")`:  constant(1),
		`XML_RELEASE("document")`: constant(1),
		`XML_RELEASE("unknown")`:  interval(0, 1),
		"RAND(4)":                 interval(0, 3),
		"RAND(X)":                 unknown(),
		"TOSTR(12)":               stringConstant("12"),
	}
	for source, want := range tests {
		operand := newOperandIR(source)
		for name, got := range map[string]flowvalue.Value{
			"oracle": proofEvalID(operand.arena, operand.expression, state),
			"flow":   floweval.EvalAbstractReaderID(operand.arena, operand.expression, state),
		} {
			if !flowvalue.SameProofValue(got, want) {
				t.Errorf("%s %s = %#v, want %#v", name, source, got, want)
			}
		}
	}
	for _, source := range []string{"PLUSONE(UNKNOWN)", "UNKNOWN(1)", "RAND()"} {
		operand := newOperandIR(source)
		for name, got := range map[string]flowvalue.Value{
			"oracle": proofEvalID(operand.arena, operand.expression, state),
			"flow":   floweval.EvalAbstractReaderID(operand.arena, operand.expression, state),
		} {
			if got.Tracked() {
				t.Errorf("%s %s = %#v, want unknown", name, source, got)
			}
		}
	}
}

func TestProofEvaluatorIntervalOperations(t *testing.T) {
	tests := []struct {
		op          string
		left, right abstractValue
		want        abstractValue
	}{
		{"+", stringConstant(""), stringConstant("x"), stringConstant("x")},
		{"+", stringConstant("x"), stringConstant(""), stringConstant("x")},
		{"+", stringConstant("x"), constant(1), unknown()},
		{"+", interval(1, 2), interval(3, 4), interval(4, 6)},
		{"-", interval(3, 5), interval(1, 2), interval(1, 4)},
		{"*", interval(-2, 3), interval(2, 4), interval(-8, 12)},
		{"/", interval(6, 8), interval(2, 2), interval(3, 4)},
		{"/", interval(1, 2), interval(-1, 1), unknown()},
		{"%", interval(0, 5), constant(3), interval(0, 2)},
		{"%", interval(-5, 0), constant(3), interval(-2, 0)},
		{"%", interval(-5, 5), constant(3), interval(-2, 2)},
		{"%", interval(-5, 5), interval(2, 3), unknown()},
		{"&&", constant(0), interval(-1, 1), constant(0)},
		{"&&", interval(1, 2), interval(-2, -1), constant(1)},
		{"||", interval(-1, 1), interval(2, 3), constant(1)},
		{"^^", interval(0, 1), interval(0, 1), interval(0, 1)},
		{"!&", constant(1), constant(1), constant(0)},
		{"!|", constant(0), constant(0), constant(1)},
		{"==", interval(0, 1), interval(2, 3), constant(0)},
		{"!=", interval(0, 1), interval(2, 3), constant(1)},
		{"<", interval(0, 1), interval(2, 3), constant(1)},
		{"<", interval(2, 3), interval(0, 1), constant(0)},
		{"<=", interval(0, 1), interval(1, 2), constant(1)},
		{"<=", interval(2, 3), interval(0, 1), constant(0)},
		{">", interval(2, 3), interval(0, 1), constant(1)},
		{">=", interval(1, 2), interval(0, 1), constant(1)},
	}
	for _, test := range tests {
		for name, got := range map[string]flowvalue.Value{
			"oracle": proofEvalBinary(test.op, test.left, test.right),
			"flow":   floweval.EvalAbstractBinary(test.op, test.left, test.right),
		} {
			if !flowvalue.SameProofValue(got, test.want) {
				t.Errorf("%s: %#v %s %#v = %#v, want %#v", name, test.left, test.op, test.right, got, test.want)
			}
		}
	}
}

func TestLegacyConstantEvaluatorCompatibility(t *testing.T) {
	valid := map[string]int{
		"+X": 3, "-X": -3, "!X": 0, "~X": -4,
		"0 && UNKNOWN": 0, "1 || UNKNOWN": 1,
		"0 !& UNKNOWN": 1, "1 !| UNKNOWN": 0,
		"UNKNOWN && 0": 0, "UNKNOWN || 1": 1,
		"UNKNOWN !& 0": 1, "UNKNOWN !| 1": 0,
		"X ? 4 # 5": 4, "ABS(-3)": 3, "SIGN(-3)": -1,
		"MAX(1, 3, 2)": 3, "MIN(1, 3, 2)": 1, "LIMIT(1, 2, 4)": 2,
		"GETBIT(4, 2)": 1, "INRANGE(3, 2, 4)": 1, "SQRT(9)": 3,
		"CBRT(1)": 1, "LOG(1)": 0, "LOG10(1)": 0, "EXPONENT(0)": 1,
		"POWER(2, 4)": 16, "COLOR_FROMRGB(1, 2, 3)": 0x010203,
	}
	for source, want := range valid {
		arena, id, ok := flowir.ParseScratchExpr(source)
		if !ok {
			t.Fatalf("parse %q", source)
		}
		got, ok := flowir.EvalConstID(&arena, id, map[string]int{"X": 3})
		if !ok || got != want {
			t.Errorf("%s = %d, %v; want %d", source, got, ok, want)
		}
	}
	for _, source := range []string{`"x"`, "UNKNOWN", "A:1", "-(-9223372036854775807 - 1)", "ABS(-9223372036854775807 - 1)", "GETBIT(1, 64)", "SQRT(-1)", "CBRT(2)", "LOG(2)", "EXPONENT(1)", "POWER(2, 54)", "COLOR_FROMRGB(256, 0, 0)", "NOSUCH(1)"} {
		arena, id, ok := flowir.ParseScratchExpr(source)
		if !ok {
			t.Fatalf("parse %q", source)
		}
		if got, ok := flowir.EvalConstID(&arena, id, nil); ok {
			t.Errorf("%s = %d, want unknown", source, got)
		}
	}
}

func TestProofStateReaderComposition(t *testing.T) {
	primary := mapStateView{values: abstractEnv{"A": constant(1), "SHARED": constant(2)}}
	fallback := integerFactReader{"B": 3, "SHARED": 4}
	readers := []flowstate.Reader{fallbackStateReader{primary: primary, fallback: fallback}, integerFactReader{"C": 5}}
	chain := chainedStateReader{readers: readers}
	for name, want := range map[string]int{"A": 1, "B": 3, "C": 5, "SHARED": 2} {
		got, ok := chain.LookupFact(flowstate.NewFactKey(name))
		if !ok || !got.IsConstant() || got.Min != want {
			t.Errorf("%s = %#v, %v; want %d", name, got, ok, want)
		}
	}
	seen := map[string]int{}
	chain.RangeFacts(func(key flowstate.FactKey, value abstractValue) bool { seen[key.Name] = value.Min; return true })
	if len(seen) != 4 || seen["SHARED"] != 2 {
		t.Fatalf("range = %v", seen)
	}
	count := 0
	chain.RangeFacts(func(flowstate.FactKey, abstractValue) bool { count++; return false })
	if count != 1 {
		t.Fatalf("early range count = %d", count)
	}
}

func TestProofEvaluatedCallArgumentPolicies(t *testing.T) {
	for _, test := range []struct {
		source string
		order  []int
	}{
		{"GCLEAR()", nil},
		{"GCLEAR(-1, 1)", []int{0}},
		{"GCLEAR(0, 1)", []int{0, 1}},
		{`CBGSETBUTTONSPRITE(-1, "normal", "hover", 0, 0, 1)`, []int{0}},
		{`CBGSETBUTTONSPRITE(1, "normal", "hover", 0, 0, 1)`, []int{0, 1, 2, 3, 4, 5}},
		{"RAND(1)", []int{0}},
	} {
		operand := newOperandIR(test.source)
		certificate := floweval.BuildProofCertificate(flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{})
		node := certificate.Nodes[certificate.Root]
		want := make([]uint32, len(test.order))
		for i, index := range test.order {
			want[i] = certificate.Args[int(node.First)+index]
		}
		if got := proofEvaluatedCallArguments(certificate, node); !slices.Equal(got, want) {
			t.Errorf("%s evaluated args = %v, want %v", test.source, got, want)
		}
	}
	if got := proofEvaluatedCallArguments(flowcertificate.Certificate{}, flowcertificate.ProofCertificateNode{First: 1, Count: 1}); got != nil {
		t.Fatalf("out-of-range args = %v", got)
	}
}

func TestSummaryWitnessValidationBoundaries(t *testing.T) {
	call := newOperandIR("F(2)")
	state := proofSummaryStateView{
		values:    abstractEnv{testSummaryFact: proofSummaryValue("USER_P + 1", "USER_P")},
		authority: *testReturnAuthority(t, "F", []string{"USER_P"}, "USER_P + 1", unknown()),
	}
	certificate := floweval.BuildProofCertificate(flowir.ExprRef{Arena: call.arena, ID: call.expression}, state)
	if value, ok := verifyTestCertificate(certificate); !ok || !flowvalue.SameProofValue(value, constant(3)) {
		t.Fatalf("valid witness = %#v, %v", value, ok)
	}
	for _, id := range []uint32{0, uint32(len(certificate.Nodes)), certificate.Root} {
		kernel := flowcertificate.KernelProofCertificate(certificate)
		kernel.Nodes = append([]pkexpr.ExprNode(nil), kernel.Nodes...)
		kernel.Nodes[kernel.Root].Right = id
		value, ok := pkexpr.Verify(kernel)
		if id == 0 {
			if !ok || !value.Constant() || value.Min != 3 {
				t.Fatalf("independent application proof with no auxiliary witness = %#v, %v", value, ok)
			}
		} else if ok {
			t.Fatalf("invalid summary witness %d accepted: %#v", id, value)
		}
	}
}

func FuzzProofEvaluatorParity(f *testing.F) {
	for _, source := range []string{"X + 1", "X < Y", "!(X != 0)", "X && (Y / 2)", "X ? Y # 3", "A>A&&0"} {
		f.Add(source, 0, 1)
	}
	f.Fuzz(func(t *testing.T, source string, x, y int) {
		if len(source) > 256 {
			t.Skip()
		}
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Skip()
		}
		reader := mapStateView{values: abstractEnv{"X": constant(x), "Y": constant(y)}}
		got := proofEvalID(arena, id, reader)
		want := floweval.EvalAbstractReaderID(arena, id, reader)
		if !proofOracleContains(got, want) {
			t.Fatalf("%q: verifier=%#v analyzer=%#v", source, got, want)
		}
	})
}
