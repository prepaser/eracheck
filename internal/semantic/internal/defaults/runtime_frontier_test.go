package defaults

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestTextFileRuntimeArgumentOrderByProfile(t *testing.T) {
	for _, test := range []struct {
		name, profile, source string
		fault                 bool
	}{
		{"em reads flags first", "emuera-em", `LOADTEXT(1/USER_X,++USER_X)`, false},
		{"legacy reads index first", "emuera-1824", `LOADTEXT(1/USER_X,++USER_X)`, true},
		{"common order differs", "common", `LOADTEXT(1/USER_X,++USER_X)`, false},
		{"legacy invalid index skips flag", "emuera-1824", `LOADTEXT(-1,1/USER_X)`, false},
		{"legacy valid index reads flag", "emuera-1824", `LOADTEXT(0,1/USER_X)`, true},
		{"legacy save skips flag", "emuera-1824", `SAVETEXT("",-1,1/USER_X)`, false},
		{"em save reads flag", "emuera-em", `SAVETEXT("",-1,1/USER_X)`, true},
		{"em earlier flag aborts", "emuera-em", `LOADTEXT(1/USER_X,ABS(-9223372036854775807-1))`, false},
		{"em earlier flag aborts before literal", "emuera-em", `LOADTEXT(1/0,ABS(-9223372036854775807-1))`, false},
		{"common save differs", "common", `SAVETEXT("",-1,1/USER_X)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := symbols.NewPolicy(model.RuntimeSettings{Engine: test.profile, Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled})
			engine := New(model.Config{Engine: test.profile}, model.LoaderFacts{}, policy, nil, Facts{}, nil, nil, true)
			store := model.NewExprStore()
			id, ok := model.ParseExpression(&store, test.source)
			if !ok {
				t.Fatalf("could not parse %q", test.source)
			}
			if fault := engine.metadataRuntimeArithmeticFault("F", &store, id, map[string]int{"USER_X": 0}); (fault != "") != test.fault {
				t.Fatalf("fault = %q, want fault %t", fault, test.fault)
			}
		})
	}
}

func TestEnumFilesStopsAfterPatternFailure(t *testing.T) {
	policy := symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled})
	engine := New(model.Config{Engine: "emuera-em"}, model.LoaderFacts{}, policy, nil, Facts{}, nil, nil, true)
	for _, test := range []struct {
		source string
		fault  bool
	}{
		{`ENUMFILES("",TOSTR(ABS(-9223372036854775807-1)),1/0)`, false},
		{`ENUMFILES("",TOSTR(1),1/0)`, true},
	} {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, test.source)
		if !ok {
			t.Fatalf("could not parse %q", test.source)
		}
		if fault := engine.metadataRuntimeArithmeticFault("F", &store, id, nil); (fault != "") != test.fault {
			t.Errorf("%q: fault = %q, want fault %t", test.source, fault, test.fault)
		}
	}
}

func TestTextFileStopsAtStateDependentMethodFailure(t *testing.T) {
	policy := symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled})
	engine := New(model.Config{Engine: "emuera-em"}, model.LoaderFacts{}, policy, nil, Facts{}, nil, nil, true)
	for _, test := range []struct {
		source string
		value  int
		fault  bool
	}{
		{`LOADTEXT(TOSTR(1/0),ABS(USER_X))`, -9223372036854775808, false},
		{`LOADTEXT(TOSTR(1/0),ABS(USER_X))`, -9223372036854775807, true},
		{`LOADTEXT(TOSTR(1/0),++USER_X+ABS(USER_X))`, -9223372036854775808, true},
	} {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, test.source)
		if !ok {
			t.Fatalf("could not parse %q", test.source)
		}
		if fault := engine.metadataRuntimeArithmeticFault("F", &store, id, map[string]int{"USER_X": test.value}); (fault != "") != test.fault {
			t.Errorf("%q with USER_X=%d: fault = %q, want fault %t", test.source, test.value, fault, test.fault)
		}
	}
}
