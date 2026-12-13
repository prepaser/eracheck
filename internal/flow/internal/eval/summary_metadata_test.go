package eval

import (
	"reflect"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
)

func TestSummarySourceIndexResolution(t *testing.T) {
	state := MapStateView{Values: abstractEnv{"I": constant(1), "J": constant(2), "N": constant(-1), "U": interval(0, 1)}}
	for _, test := range []struct{ source, want string }{
		{"VALUE", "VALUE"}, {"$ARRAY:A:0", "$ARRAY:A:0"},
		{"$ARRAY:A:$INDEX:I:0:$INDEX:J", "$ARRAY:A:1:0:2"},
		{"$ARRAY:", ""}, {"$ARRAY:A:", ""}, {"$ARRAY:A:$INDEX", ""},
		{"$ARRAY:A:$INDEX:", ""}, {"$ARRAY:A:$INDEX:N", ""},
		{"$ARRAY:A:$INDEX:U", ""}, {"$ARRAY:A:$INDEX:MISSING", ""},
	} {
		got, ok := flowcertificate.ResolveSummarySourceFact(test.source, state)
		if got != test.want || ok != (test.want != "") {
			t.Fatalf("%s resolved to %q, %v", test.source, got, ok)
		}
	}
	if _, ok := flowcertificate.ResolveSummarySourceFact("$ARRAY:A:$INDEX:I", nil); ok {
		t.Fatal("index resolved without state")
	}
}

func TestSummaryDefaultValueRejectsDynamicSource(t *testing.T) {
	for source, expected := range map[string]abstractValue{"3": constant(3), "1+2": constant(3), `"ok"`: stringConstant("ok")} {
		got, ok := flowcertificate.SummaryDefaultValue(source)
		if !ok || !reflect.DeepEqual(got, expected) {
			t.Fatalf("%s: %+v, %v", source, got, ok)
		}
	}
	for _, source := range []string{"(", "VALUE", "RAND:2", `SETVAR("VALUE", 1)`} {
		if _, ok := flowcertificate.SummaryDefaultValue(source); ok {
			t.Fatalf("dynamic default accepted: %s", source)
		}
	}
}

func TestOmittedArgumentContractRequiresExplicitNonRefDefault(t *testing.T) {
	base := flowcall.Summary{ParameterCount: 1, ParameterOptional: []bool{true}, ParameterDefaults: []string{"3"}}
	if !SummaryCallArityFlow(base, 0) || !SummaryCallArityFlow(base, 1) || SummaryCallArityFlow(base, 2) {
		t.Fatal("valid optional argument arity was misclassified")
	}
	for _, mutate := range []func(*flowcall.Summary){
		func(s *flowcall.Summary) { s.ParameterOptional = nil },
		func(s *flowcall.Summary) { s.ParameterOptional = []bool{false} },
		func(s *flowcall.Summary) { s.ParameterDefaults = nil },
		func(s *flowcall.Summary) { s.ParameterDefaults = []string{""} },
		func(s *flowcall.Summary) { s.ParameterDefaults = []string{"RAND:2"} },
		func(s *flowcall.Summary) { s.RefParams = map[int]bool{0: true} },
	} {
		changed := base
		mutate(&changed)
		if SummaryCallArityFlow(changed, 0) {
			t.Fatalf("unsafe omitted argument accepted: %+v", changed)
		}
	}
}
