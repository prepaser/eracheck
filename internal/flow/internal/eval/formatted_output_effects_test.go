package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFormattedOutputUsesEarlierEffects(t *testing.T) {
	for _, tc := range []struct {
		source string
		facts  abstractEnv
		output string
	}{
		{`PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4),6,LEFT}`, abstractEnv{abstractEmueraEMProfileFact: constant(1), "$ARRAY:USER_S:0": flowvalue.StringConstant("before")}, "$ARRAY:USER_S:0"},
		{`PRINTFORM {0,XML_GET("<root/>","/root",USER_S:1,4)}`, abstractEnv{abstractEmueraEMProfileFact: constant(1), "$ARRAY:USER_S:0": flowvalue.StringConstant("before")}, "$ARRAY:USER_S:0"},
		{`PRINTFORM {++USER_N}{XML_GET("<root/>","/root",USER_N,4)}`, abstractEnv{abstractEmueraEMProfileFact: constant(1), "USER_N": constant(0), "$ARRAY:RESULTS:0": flowvalue.StringConstant("before")}, "$ARRAY:RESULTS:0"},
		{`PRINTFORM {DT_CREATE("d")}%DT_TOXML("d",USER_S:1)%`, abstractEnv{abstractEmueraEMProfileFact: constant(1), "$STATE:DT:d": constant(0), "$ARRAY:USER_S:0": flowvalue.StringConstant("before")}, "$ARRAY:USER_S:0"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			applyFormattedFragments(FormattedExpressionEffectSources(flowir.ParseStatement(tc.source).Operands), MapStateView{Values: tc.facts})
			if value := tc.facts[tc.output]; value.Tracked() {
				t.Fatalf("stale output survived: %+v", value)
			}
		})
	}
}

func TestSkippedFormattedOutputOperands(t *testing.T) {
	for _, source := range []string{
		`0 ? @"{XML_GET("<root/>","/root",USER_S:1,4)}" # "skip"`,
		`0 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}")`,
	} {
		arena := flowir.NewExprArena()
		operand := flowir.NewOperandIRIn(arena, source)
		if !operand.Parsed {
			t.Fatalf("failed to parse %q", source)
		}
		state := MapStateView{Values: abstractEnv{abstractEmueraEMProfileFact: constant(1)}}
		if got := appendFormattedOperandFragments(nil, arena, operand.Expression, state); len(got) != 0 {
			t.Errorf("skipped branch fragments = %q", got)
		}
	}
}

func TestFormattedOutputDoesNotPruneMutableCondition(t *testing.T) {
	arena := flowir.NewExprArena()
	operand := flowir.NewOperandIRIn(arena, `TOSTR(++USER_N) + (USER_N ? @"{XML_GET("<root/>","/root",USER_S:1,4)}" # "")`)
	if !operand.Parsed {
		t.Fatal("failed to parse expression")
	}
	state := MapStateView{Values: abstractEnv{abstractEmueraEMProfileFact: constant(1), "USER_N": constant(0)}}
	if got := appendFormattedOperandFragments(nil, arena, operand.Expression, state); len(got) == 0 {
		t.Fatal("mutable condition was treated as a constant")
	}
}

func TestRuntimeFormattedBranches(t *testing.T) {
	for _, test := range []struct {
		source string
		value  int
	}{
		{`\@0?{++USER_X}#skip\@`, 0},
		{`\@1?{++USER_X}#skip\@`, 1},
		{`\@ARG?{++USER_X}#{++USER_X}\@`, 1},
		{`{++USER_X}{++USER_X}`, 2},
		{`{++USER_X,,LEFT}`, 1},
		{`\@ARG?yes#no\@`, 0},
	} {
		t.Run(test.source, func(t *testing.T) {
			state := MapStateView{Values: abstractEnv{"USER_X": constant(0), "USER_Z": constant(0)}}
			applyRuntimeFormattedBody(test.source, state, 0)
			got, ok := state.LookupFact(flowstate.NewFactKey("USER_X"))
			if !ok || !got.IsConstant() || got.Min != test.value {
				t.Fatalf("USER_X = %+v, want %d", got, test.value)
			}
			if value, ok := state.LookupFact(flowstate.NewFactKey("USER_Z")); !ok || !value.IsConstant() || value.Min != 0 {
				t.Fatalf("unrelated fact = %+v, present %v", value, ok)
			}
		})
	}
}

func TestRuntimeFormattedTypeFailureClearsFacts(t *testing.T) {
	for _, source := range []string{`{"text"}`, `{1,"wide"}`, `%1%`, `%"text","wide"%`, `\@"text"?yes#no\@`} {
		t.Run(source, func(t *testing.T) {
			state := MapStateView{Values: abstractEnv{"USER_X": constant(0)}}
			if applyRuntimeFormattedBodyWithContext(source, state, nil, nil, 0) {
				t.Fatal("expected type failure")
			}
			if _, ok := state.LookupFact(flowstate.NewFactKey("USER_X")); ok {
				t.Fatal("mutable fact survived type failure")
			}
		})
	}
}

func TestFormattedBranchEffectFree(t *testing.T) {
	state := MapStateView{Values: abstractEnv{"USER_X": constant(1)}}
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{`plain`, true}, {`{1}{USER_X}`, true}, {`%"text"%`, true},
		{`{USER_UNKNOWN}`, false}, {`{++USER_X}`, false}, {`{1/USER_X}`, false},
		{`{1,-1}`, false}, {`{"text"}`, false}, {`%1%`, false}, {`\@1?yes#no\@`, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			if got := formattedBranchEffectFree(tc.source, state); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
