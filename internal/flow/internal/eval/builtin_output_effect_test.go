package eval

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestRegexOutputInvalidatesAliasedNumericElement(t *testing.T) {
	for _, flag := range []string{"0", "1"} {
		state := abstractEnv{
			"$CONTEXT:HAS_REF": constant(1),
			"$CONTEXT:REF:REF": constant(1),
			"$ARRAY:REF:1":     constant(1),
			"$ARRAY:REF:2":     constant(2),
			"$ARRAY:RESULT:1":  constant(1),
		}
		args := flowir.TypedOperandsIn(nil, []string{`"a"`, `"(a)"`, flag})
		if !ApplyOutputBuiltinEffects("REGEXPMATCH", args, MapStateView{Values: state}) {
			t.Fatal("REGEXPMATCH output was not handled")
		}
		_, firstExists := state["$ARRAY:REF:1"]
		if firstExists != (flag == "0") {
			t.Fatalf("flag %s: REF:1 present=%v, state=%#v", flag, firstExists, state)
		}
		if value := state["$ARRAY:REF:2"]; !value.IsConstant() || value.Min != 2 {
			t.Fatalf("flag %s: unrelated REF:2 changed: %#v", flag, state)
		}
	}
}

func htmlSubstringInvocation() flowcall.SummaryInvocation {
	return flowcall.SummaryInvocation{Target: "HTML_SUBSTRING", BuiltinEffect: EffectEngine, BuiltinTransfer: BuiltinTransferResults}
}

func mapGetKeysInvocation(args ...string) flowcall.SummaryInvocation {
	return flowcall.SummaryInvocation{Target: "MAP_GETKEYS", Args: args, BuiltinEffect: EffectEngine, BuiltinTransfer: BuiltinTransferMapGetKeys}
}

func TestMapGetKeysInvalidatesOutputForms(t *testing.T) {
	initial := abstractEnv{
		"RESULTS": stringConstant("old"),
		"RESULT":  constant(7),
		"OUT":     stringConstant("old"),
		"VALUE":   constant(3),
	}
	for _, test := range []struct {
		name string
		args []string
		gone []string
	}{
		{name: "one argument", args: []string{"\"m\""}},
		{name: "results", args: []string{"\"m\"", "1"}, gone: []string{"RESULTS", "RESULT"}},
		{name: "disabled results", args: []string{"\"m\"", "0"}},
		{name: "explicit array", args: []string{"\"m\"", "OUT", "1"}, gone: []string{"OUT", "RESULT"}},
		{name: "disabled array", args: []string{"\"m\"", "OUT", "0"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := cloneEnv(initial)
			clearMapKeyInvocationState(MapStateAccess(out), mapGetKeysInvocation(test.args...), true)
			for _, name := range test.gone {
				if _, ok := out[name]; ok {
					t.Fatalf("%s survived MAP_GETKEYS: %#v", name, out)
				}
			}
			if out["VALUE"].Min != 3 {
				t.Fatalf("unrelated numeric fact changed: %#v", out)
			}
			if test.name != "results" && out["RESULTS"].Text != "old" {
				t.Fatalf("expression changed RESULTS: %#v", out)
			}
		})
	}
}

func TestMapGetKeysPreservesUnrelatedFactsAndSkipsZeroFlag(t *testing.T) {
	initial := abstractEnv{
		"RESULTS": stringConstant("old"),
		"RESULT":  constant(7),
		"OUT":     stringConstant("old"),
		"VALUE":   constant(3),
	}
	writtenState := cloneEnv(initial)
	if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(`MAP_GETKEYS "m", OUT, 1`)), MapStateView{Values: writtenState}) {
		t.Fatal("MAP_GETKEYS transfer was not handled")
	}
	written := writtenState
	for _, name := range []string{"OUT", "RESULT", "RESULTS"} {
		if _, ok := written[name]; ok {
			t.Fatalf("%s survived explicit MAP_GETKEYS output: %#v", name, written)
		}
	}
	for _, name := range []string{"VALUE"} {
		if _, ok := written[name]; !ok {
			t.Fatalf("%s was invalidated by unrelated MAP_GETKEYS output: %#v", name, written)
		}
	}
	skippedState := cloneEnv(initial)
	if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(`MAP_GETKEYS "m", OUT, 0`)), MapStateView{Values: skippedState}) {
		t.Fatal("zero-flag MAP_GETKEYS transfer was not handled")
	}
	skipped := skippedState
	for _, name := range []string{"RESULT", "OUT", "VALUE"} {
		if _, ok := skipped[name]; !ok {
			t.Fatalf("%s was invalidated despite a zero MAP_GETKEYS flag: %#v", name, skipped)
		}
	}
	if _, ok := skipped["RESULTS"]; ok {
		t.Fatalf("command return left RESULTS unchanged: %#v", skipped)
	}
	for _, source := range []string{`MAP_GETKEYS "m"`, `MAP_GETKEYS "m", 0`} {
		out := cloneEnv(initial)
		if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(source)), MapStateView{Values: out}) {
			t.Fatalf("%s transfer was not handled", source)
		}
		if _, ok := out["RESULTS"]; ok {
			t.Fatalf("%s retained RESULTS: %#v", source, out)
		}
		for _, name := range []string{"RESULT", "OUT", "VALUE"} {
			if _, ok := out[name]; !ok {
				t.Fatalf("%s was invalidated by %s: %#v", name, source, out)
			}
		}
	}
	flagState := cloneEnv(initial)
	flagState["RESULTS"] = stringConstant("")
	if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(`MAP_GETKEYS "m", STRLENS(RESULTS)`)), MapStateView{Values: flagState}) {
		t.Fatal("computed-flag MAP_GETKEYS transfer was not handled")
	}
	if value, ok := flagState["RESULT"]; !ok || !value.IsConstant() || value.Min != 7 {
		t.Fatalf("flag was evaluated after command return: %#v", flagState)
	}
}

func TestMapGetKeysInvalidatesArrayAliasesForElementTargets(t *testing.T) {
	initial := abstractEnv{
		"OUT":            stringConstant("old"),
		"$ARRAY:OUT:0":   stringConstant("old"),
		"$ARRAY:OUT:1":   stringConstant("next"),
		"$ARRAY:OTHER:0": stringConstant("other"),
		"UNRELATED":      constant(7),
		"RESULT":         constant(8),
		"RESULTS":        stringConstant("old"),
	}
	out := cloneEnv(initial)
	clearMapKeyInvocationState(MapStateAccess(out), mapGetKeysInvocation(`"m"`, "OUT:0", "1"), true)
	for _, name := range []string{"OUT", "$ARRAY:OUT:0", "$ARRAY:OUT:1", "RESULT"} {
		if _, ok := out[name]; ok {
			t.Fatalf("%s survived element-target output: %#v", name, out)
		}
	}
	for _, name := range []string{"$ARRAY:OTHER:0", "UNRELATED", "RESULTS"} {
		if _, ok := out[name]; !ok {
			t.Fatalf("%s was invalidated by element-target output: %#v", name, out)
		}
	}

	skipped := cloneEnv(initial)
	clearBuiltinInvocationState(skipped, mapGetKeysInvocation(`"m"`, "OUT:0", "0"))
	for _, name := range []string{"OUT", "$ARRAY:OUT:0", "$ARRAY:OUT:1", "$ARRAY:OTHER:0", "UNRELATED", "RESULT", "RESULTS"} {
		if _, ok := skipped[name]; !ok {
			t.Fatalf("%s was invalidated despite zero flag: %#v", name, skipped)
		}
	}

	for _, source := range []string{
		`MAP_GETKEYS "m", OUT:0, 1`,
		`MAP_GETKEYS "m", OUT:INDEX, 1`,
	} {
		out := cloneEnv(initial)
		if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(source)), MapStateView{Values: out}) {
			t.Fatalf("%s transfer was not handled", source)
		}
		for _, name := range []string{"OUT", "$ARRAY:OUT:0", "$ARRAY:OUT:1", "RESULT", "RESULTS"} {
			if _, ok := out[name]; ok {
				t.Fatalf("%s survived direct %s transfer: %#v", name, source, out)
			}
		}
		for _, name := range []string{"UNRELATED"} {
			if _, ok := out[name]; !ok {
				t.Fatalf("%s was invalidated by direct %s transfer: %#v", name, source, out)
			}
		}
	}
	for _, source := range []string{
		`MAP_GETKEYS "m", OUT:0, 0`,
		`MAP_GETKEYS "m", OUT:INDEX, 0`,
	} {
		out := cloneEnv(initial)
		if !TransferBuiltinAbstractStateIR(newStatementIR(location{}, parseStatement(source)), MapStateView{Values: out}) {
			t.Fatalf("%s transfer was not handled", source)
		}
		if _, ok := out["RESULTS"]; ok {
			t.Fatalf("zero-flag command %s retained RESULTS: %#v", source, out)
		}
		for _, name := range []string{"OUT", "$ARRAY:OUT:0", "$ARRAY:OUT:1", "$ARRAY:OTHER:0", "UNRELATED", "RESULT"} {
			if _, ok := out[name]; !ok {
				t.Fatalf("%s was invalidated by zero-flag command: %#v", name, out)
			}
		}
	}
}

func TestMapGetKeysUnknownOutputClearsStringAliasesOnly(t *testing.T) {
	initial := abstractEnv{
		"TEXT":    stringConstant("old"),
		"VALUE":   constant(3),
		"RESULT":  constant(7),
		"RESULTS": stringConstant("old-results"),
	}
	out := cloneEnv(initial)
	clearBuiltinInvocationState(out, mapGetKeysInvocation(`"m"`, "OUT:INDEX", "1"))
	for _, name := range []string{"TEXT", "RESULT"} {
		if _, ok := out[name]; ok {
			t.Fatalf("%s survived unknown MAP_GETKEYS output: %#v", name, out)
		}
	}
	for _, name := range []string{"VALUE"} {
		if _, ok := out[name]; !ok {
			t.Fatalf("%s was invalidated by unknown MAP_GETKEYS output: %#v", name, out)
		}
	}
	if _, ok := out["RESULTS"]; ok {
		t.Fatalf("RESULTS survived unknown MAP_GETKEYS output: %#v", out)
	}
}

func TestMapGetKeysCommandFlowClearsResults(t *testing.T) {
	for _, test := range []struct {
		source     string
		writesData bool
	}{
		{`MAP_GETKEYS "m"`, false},
		{`MAP_GETKEYS "m",0`, false},
		{`MAP_GETKEYS "m",1`, true},
		{`MAP_GETKEYS "m",OUT,0`, false},
		{`MAP_GETKEYS "m",OUT,1`, true},
	} {
		t.Run(test.source, func(t *testing.T) {
			values := map[string]int{"RESULTS": 1, "RESULT": 2, "OUT": 3, "VALUE": 4}
			ApplyBuiltinFlowIR(newStatementIR(location{}, parseStatement(test.source)), values, nil)
			if _, ok := values["RESULTS"]; ok {
				t.Fatalf("command return retained RESULTS: %v", values)
			}
			if _, ok := values["RESULT"]; ok == test.writesData {
				t.Fatalf("RESULT presence does not match output flag: %v", values)
			}
			if values["VALUE"] != 4 {
				t.Fatalf("unrelated value changed: %v", values)
			}
		})
	}
}

func TestHTMLSubstringInvocationOnlyInvalidatesResults(t *testing.T) {
	initial := abstractEnv{
		"RESULTS":              stringConstant("old"),
		"RESULT":               constant(7),
		"VALUE":                constant(3),
		testMapStateFact:       constant(1),
		testDataTableStateFact: constant(2),
	}
	out := transferAbstractWithEffects(
		parseStatement("VALUE = 1"), initial, nil, []flowcall.SummaryInvocation{htmlSubstringInvocation()},
	)
	if _, ok := out["RESULTS"]; ok {
		t.Fatalf("RESULTS survived HTML_SUBSTRING: %#v", out)
	}
	for _, name := range []string{"RESULT", "VALUE", testMapStateFact, testDataTableStateFact} {
		if _, ok := out[name]; !ok {
			t.Fatalf("%s was invalidated by HTML_SUBSTRING: %#v", name, out)
		}
	}
}

func TestHTMLSubstringInvocationFactStateParity(t *testing.T) {
	initial := abstractEnv{
		"RESULTS": stringConstant("old"),
		"RESULT":  constant(7),
		"VALUE":   constant(3),
	}
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
	ClearBuiltinInvocationStateView(FactStateView{State: &facts, Interner: interner}, htmlSubstringInvocation())
	mapValues := cloneEnv(initial)
	clearBuiltinInvocationState(mapValues, htmlSubstringInvocation())
	got := facts.Materialize(interner)
	if !flowvalue.EqualEnv(got, mapValues) {
		t.Fatalf("map/fact builtin transfer mismatch: map=%#v fact=%#v", mapValues, got)
	}
	if _, ok := got["RESULTS"]; ok {
		t.Fatalf("RESULTS survived FactID transfer: %#v", got)
	}
	for _, name := range []string{"RESULT", "VALUE"} {
		if _, ok := got[name]; !ok {
			t.Fatalf("%s was invalidated by FactID transfer: %#v", name, got)
		}
	}
}
