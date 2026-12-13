package lineage

import (
	"testing"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeNestedPrintSkipAuthority(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	const source = "PRINTV ABS(++USER_X)"
	cases := []struct {
		name   string
		before []string
		after  []string
		state  runtimeSkipState
	}{
		{"entry unknown", nil, nil, runtimeSkipUnknown},
		{"enabled", []string{"SKIPDISP 0"}, nil, runtimeSkipOff},
		{"skipped", []string{"SKIPDISP 1"}, nil, runtimeSkipOn},
		{"literal string assignment preserves skip", []string{"SKIPDISP 1", `USER_S '= "{++USER_Z}"`}, nil, runtimeSkipOn},
		{"noskip", []string{"SKIPDISP 1", "NOSKIP"}, []string{"ENDNOSKIP"}, runtimeSkipOff},
		{"restored", []string{"SKIPDISP 1", "NOSKIP", "SKIPDISP 0", "ENDNOSKIP"}, nil, runtimeSkipOn},
		{"saved off retains on", []string{"SKIPDISP 0", "NOSKIP", "SKIPDISP 1", "ENDNOSKIP"}, nil, runtimeSkipOn},
		{"conditional uncertainty", []string{"IF USER_FLAG", "SKIPDISP 0", "ENDIF"}, nil, runtimeSkipUnknown},
		{"conditional off", []string{"SKIPDISP 0", "IF USER_FLAG", "SKIPDISP 0", "ENDIF"}, nil, runtimeSkipOff},
		{"conditional on", []string{"SKIPDISP 1", "IF USER_FLAG", "SKIPDISP 1", "ENDIF"}, nil, runtimeSkipOn},
		{"call uncertainty", []string{"SKIPDISP 0", "CALL HELPER"}, nil, runtimeSkipUnknown},
		{"prior output may restructure a call", []string{"SKIPDISP 1", `PRINTV GETNUM(ITEMPRICE,"KEY",USER_METHOD())`}, nil, runtimeSkipUnknown},
		{"skipped pure outputs", []string{"SKIPDISP 1", "PRINTV 1/USER_X", "PRINTFORM {1/USER_X}", "PRINTS TOSTR(1/USER_X)", "PRINTFORMS TOSTR(1/USER_X)"}, nil, runtimeSkipOn},
		{"skipped mixed format", []string{"SKIPDISP 1", `PRINTFORM escaped \{text\} {USER_X,4,RIGHT} %"ok"%`}, nil, runtimeSkipOn},
		{"skipped malformed format", []string{"SKIPDISP 1", `PRINTFORM {USER_X,4,CENTER}`}, nil, runtimeSkipUnknown},
		{"output with mutation", []string{"SKIPDISP 1", "PRINTFORMS TOSTR(++USER_X)"}, nil, runtimeSkipUnknown},
		{"output while active", []string{"SKIPDISP 0", "PRINTFORMS TOSTR(1/USER_X)"}, nil, runtimeSkipUnknown},
		{"goto skips enabling", []string{"GOTO TARGET", "SKIPDISP 0", "$TARGET"}, nil, runtimeSkipUnknown},
		{"loop joins states", []string{"SKIPDISP 1", "WHILE USER_FLAG", "SKIPDISP 0", "WEND"}, nil, runtimeSkipUnknown},
		{"unknown engine command", []string{"SKIPDISP 1", "STOPCALLTRAIN"}, nil, runtimeSkipUnknown},
		{"conditionally folded call", []string{"SKIPDISP 0 && USER_METHOD()"}, nil, runtimeSkipUnknown},
		{"non syntax whitespace", []string{"\u00a0SKIPDISP 0"}, nil, runtimeSkipUnknown},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_X", "#DIM USER_FLAG"}
			lines = append(lines, test.before...)
			lines = append(lines, source)
			lines = append(lines, test.after...)
			lines = append(lines, "RETURN")
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			state := runtimeSourceSkipStateForFunction(function, source, policy, SyntaxPolicy{})
			if state != test.state {
				t.Fatalf("skip state = %v, want %v", state, test.state)
			}
			statement := RuntimeStatementPreservationWitness{
				Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM, FunctionOwner: "MAIN",
				Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}},
			}
			witness := RuntimeFactWitness{
				Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
				NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement},
			}
			if got := VerifyRuntimeFact(witness); got != (test.state == runtimeSkipOff) {
				t.Fatalf("executed increment = %v, skip state %v", got, test.state)
			}
			if got := runtimeSkippedNestedPrintPreserves(statement, function.CFG.FunctionIdentity); got != (test.state == runtimeSkipOn) {
				t.Fatalf("skipped preservation = %v, skip state %v", got, test.state)
			}
		})
	}
}

func TestRuntimeSkippedNestedPrintRejectsForgedAndUnsafeSources(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	const source = "PRINTV ABS(++USER_X)"
	for _, test := range []struct {
		name  string
		lines []string
	}{
		{"duplicate source", []string{"@MAIN", "#DIM USER_X", "SKIPDISP 1", source, source, "RETURN"}},
		{"shadowed builtin", []string{"@MAIN", "#DIM USER_X", "SKIPDISP 1", source, "RETURN", "@ABS(ARG)", "#FUNCTION", "RETURNF ARG"}},
		{"unsafe construction", []string{"@MAIN", "#DIM USER_X", "SKIPDISP 1", `PRINTV GETNUM(ITEMPRICE,"KEY",++USER_X)`, "RETURN"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority, _ := dynamicMethodAuthority(t, policy, test.lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			statementSource := source
			if test.name == "unsafe construction" {
				statementSource = test.lines[3]
			}
			statement := RuntimeStatementPreservationWitness{
				Source: statementSource, Fact: "USER_X", FunctionOwner: "MAIN", NamePolicy: policy, Profile: EngineEmueraEM,
				Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}},
			}
			if runtimeSkippedNestedPrintPreserves(statement, function.CFG.FunctionIdentity) || runtimeSkippedNestedPrintPreserves(statement, "other") {
				t.Fatal("unbound or construction-unsafe source was accepted")
			}
		})
	}
}

func TestRuntimeSkippedNestedPrintLineage(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	const source = "PRINTV ABS(++USER_X)"
	lines := []string{"@MAIN", "#DIM USER_X", "USER_X=0", "SKIPDISP 1", source, "SKIPDISP 0", "PRINTV 1/USER_X", "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	indexes := map[string]int{}
	for index, node := range function.CFG.Nodes {
		indexes[node.Source] = index
	}
	declarations := []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}
	preserve := func(source string) RuntimeFactTransition {
		statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", FunctionOwner: "MAIN", NamePolicy: policy, Declarations: declarations, FunctionShadowAuthority: &shadow}
		return RuntimeFactTransition{Node: indexes[source], PreserveStatement: &statement}
	}
	witness := RuntimeFactLineageWitness{
		CFG: function.CFG, Node: indexes["PRINTV 1/USER_X"], Fact: "USER_X", Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: indexes["USER_X=0"], Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "USER_X=0", Fact: "USER_X", Target: "USER_X", Value: Constant(0), NamePolicy: policy, Declarations: declarations}},
			preserve("SKIPDISP 1"), preserve(source), preserve("SKIPDISP 0"),
		},
	}
	if got := DiagnoseRuntimeFactLineage(witness); !got.Verified {
		t.Fatalf("skipped print did not preserve the source value: %+v", got)
	}
	witness.Transitions[2].PreserveStatement.FunctionOwner = "OTHER"
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("foreign source owner retained skipped preservation")
	}
}

func TestRuntimeSkipStateUsesInitialScalarCondition(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, test := range []struct {
		name, prefix string
		want         runtimeSkipState
	}{
		{"true", "USER_I=1", runtimeSkipOn},
		{"false", "USER_I=0", runtimeSkipOff},
		{"unresolved", "USER_I=RAND:2", runtimeSkipUnknown},
		{"reference", "USER_I=USER_REF", runtimeSkipUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_I", "#DIM USER_REF", test.prefix, "IF USER_I", "SKIPDISP 1", "ELSE", "SKIPDISP 0", "ENDIF", "PRINTV ++USER_I", "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			if got := runtimeSourceSkipStateForFunction(function, "PRINTV ++USER_I", policy, function.CFG.SyntaxPolicy); got != test.want {
				t.Fatalf("skip state = %v, want %v", got, test.want)
			}
		})
	}
}
