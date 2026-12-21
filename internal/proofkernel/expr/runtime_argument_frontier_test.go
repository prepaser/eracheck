package expr

import (
	"math"
	"testing"
)

func TestActivationGuardedReplay(t *testing.T) {
	for _, name := range []string{"GETKEY", "GETKEYTRIGGERED"} {
		c := ExprCertificate{UseVerifierContracts: true, Profile: EngineEmueraEM}
		node := ExprNode{Symbol: name, Count: 1, Provenance: BuiltinProvenance}
		args := []uint32{1}
		if len(expressionCallEvaluationArguments(c, node, args)) != 1 || len(evaluatedCallArguments(c, node, args)) != 0 || expressionArgumentEvaluation(c, node, args, 0) != ArgumentMayEvaluate {
			t.Errorf("%s argument must be possible but not guaranteed", name)
		}
	}
}

func TestRuntimeArgumentFrontiers(t *testing.T) {
	for _, test := range []struct {
		name      string
		values    []Value
		index     int
		sp, known bool
		want      ArgumentEvaluation
	}{
		{"GETCHARA", []Value{Constant(1), Constant(2)}, 1, false, true, ArgumentSkipped},
		{"GETCHARA", []Value{Constant(1), Constant(2)}, 1, true, true, ArgumentMustEvaluate},
		{"GETCHARA", []Value{Constant(1), Constant(2)}, 1, false, false, ArgumentMayEvaluate},
		{"GETSPCHARA", []Value{Constant(1)}, 0, false, true, ArgumentSkipped},
		{"GETSPCHARA", []Value{Constant(1)}, 0, true, true, ArgumentMustEvaluate},
		{"GETSPCHARA", []Value{Constant(1)}, 0, false, false, ArgumentMayEvaluate},
		{"COLOR_FROMRGB", []Value{Constant(256), Constant(1), Constant(1)}, 1, false, false, ArgumentSkipped},
		{"COLOR_FROMRGB", []Value{Constant(1), Constant(-1), Constant(1)}, 2, false, false, ArgumentSkipped},
		{"COLOR_FROMRGB", []Value{Interval(0, 256), Constant(1), Constant(1)}, 1, false, false, ArgumentMayEvaluate},
		{"COLOR_FROMRGB", []Value{Constant(0), Constant(255), Constant(1)}, 2, false, false, ArgumentMustEvaluate},
		{"CONVERT", []Value{Constant(1), Constant(3)}, 0, false, false, ArgumentSkipped},
		{"CONVERT", []Value{Constant(1), Constant(10)}, 0, false, false, ArgumentMustEvaluate},
		{"CONVERT", []Value{Constant(1), Unknown()}, 0, false, false, ArgumentMayEvaluate},
	} {
		context := ArgumentEvaluationContext{
			ValueAt:      func(index int) (Value, bool) { return test.values[index], test.values[index].Tracked() },
			SPCharacters: func() (bool, bool) { return test.sp, test.known },
		}
		if got := BuiltinArgumentEvaluation(test.name, test.index, len(test.values), context); got != test.want {
			t.Errorf("%s argument %d: got %v, want %v", test.name, test.index, got, test.want)
		}
	}
}

type testSPAuthority struct {
	enabled bool
	known   bool
	digest  string
}

func (s testSPAuthority) LookupEvaluationSource(uint32) (string, bool) { return "", false }
func (s testSPAuthority) CertificateSPCharactersContext() (bool, bool, string) {
	return s.enabled, s.known, s.digest
}

func TestSPArgumentModeRequiresMatchingSourceContext(t *testing.T) {
	node := ExprNode{Symbol: "GETSPCHARA"}
	for _, test := range []struct {
		captured  string
		authority testSPAuthority
		want      ArgumentEvaluation
	}{
		{"catalog-a", testSPAuthority{false, true, "catalog-a"}, ArgumentSkipped},
		{"catalog-a", testSPAuthority{true, true, "catalog-a"}, ArgumentMustEvaluate},
		{"catalog-a", testSPAuthority{false, true, "catalog-b"}, ArgumentMayEvaluate},
		{"", testSPAuthority{false, true, ""}, ArgumentMayEvaluate},
		{"catalog-a", testSPAuthority{false, false, "catalog-a"}, ArgumentMayEvaluate},
	} {
		certificate := ExprCertificate{ArrayCatalogDigest: test.captured, EvaluationSources: test.authority}
		if got := expressionArgumentEvaluation(certificate, node, []uint32{0}, 0); got != test.want {
			t.Errorf("captured %q authority %+v: got %v, want %v", test.captured, test.authority, got, test.want)
		}
	}
}

func TestDataTableRowSetCountRequiresSafeEvaluation(t *testing.T) {
	node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "DT_ROW_SET", Count: 5}
	nodes := []ExprNode{{}, {Kind: ExprString}, {Kind: ExprFact}, {Kind: ExprFact}, {Kind: ExprFact}, {Kind: ExprInteger}}
	certificate := ExprCertificate{Nodes: nodes, Args: []uint32{1, 2, 3, 4, 5}, Profile: EngineEmueraEM, UseVerifierContracts: true}
	args := []Value{String("T"), Constant(0), String(""), Unknown(), Constant(0)}
	contract, ok := certificateMethodContract(certificate, node, args)
	if !ok || contract.Minimum != -2 {
		t.Fatalf("nonnegative count: %+v, %v", contract, ok)
	}
	args[4] = Constant(-3)
	contract, ok = certificateMethodContract(certificate, node, args)
	if !ok || contract.Minimum != math.MinInt {
		t.Fatalf("negative count: %+v, %v", contract, ok)
	}
	args[4] = Constant(0)
	certificate.Nodes[2] = ExprNode{Kind: ExprUnary, Symbol: "++", Left: 3}
	contract, ok = certificateMethodContract(certificate, node, args)
	if !ok || contract.Minimum != math.MinInt {
		t.Fatalf("stateful preceding argument: %+v, %v", contract, ok)
	}
}

type spStatementSources struct{ testSPAuthority }

func (s spStatementSources) LookupEvaluationSource(uint32) (string, bool) {
	return "ADDSPCHARA F(ARR)", true
}

func TestSPCommandEvaluationRequiresEnabledContext(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "ARR"}, {Kind: ExprCall, Symbol: "F", Count: 1}},
		Args:  []uint32{1}, Root: 2, Source: "F(ARR)", Profile: EngineEmueraEM, ArrayCatalogDigest: "catalog",
	}
	for _, test := range []struct {
		authority testSPAuthority
		want      bool
	}{
		{testSPAuthority{true, true, "catalog"}, true},
		{testSPAuthority{false, true, "catalog"}, false},
		{testSPAuthority{true, false, "catalog"}, false},
		{testSPAuthority{true, true, "other"}, false},
	} {
		certificate.EvaluationSources = spStatementSources{test.authority}
		if _, ok := BindStatementEvaluation(certificate, 1); ok != test.want {
			t.Errorf("authority %+v: got %v, want %v", test.authority, ok, test.want)
		}
	}
}
