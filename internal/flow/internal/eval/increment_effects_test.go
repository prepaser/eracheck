package eval

import (
	"fmt"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestAssignmentIndexIncrementIsEvaluatedOnce(t *testing.T) {
	for _, test := range []struct {
		source string
		index  int
	}{
		{source: "A:++I = 1", index: 1},
		{source: "A:I++ = 1", index: 0},
	} {
		out := transferAbstract(parseStatement(test.source), abstractEnv{"I": constant(0)})
		if value := out["I"]; !value.IsConstant() || value.Min != 1 {
			t.Fatalf("%s left I=%+v, want 1", test.source, value)
		}
		name := fmt.Sprintf("$ARRAY:A:%d", test.index)
		if value := out[name]; !value.IsConstant() || value.Min != 1 {
			t.Fatalf("%s wrote %s=%+v, want 1", test.source, name, value)
		}
	}
}

func TestAssignmentEvaluatesValueBeforeIncrementedIndex(t *testing.T) {
	out := transferAbstract(parseStatement("A:I++ = I + 1"), abstractEnv{"I": constant(0)})
	if value := out["I"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("index state=%+v, want 1", value)
	}
	if value := out["$ARRAY:A:0"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("assigned value=%+v, want 1", value)
	}
}

func TestIncrementStatementMutatesItsArrayIndex(t *testing.T) {
	out := transferAbstract(parseStatement("A:I++ ++"), abstractEnv{
		"I": constant(0), "$ARRAY:A:0": constant(0),
	})
	if value := out["I"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("index state=%+v, want 1", value)
	}
	if value := out["$ARRAY:A:0"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("array state=%+v, want 1", value)
	}
}

func TestBuiltinTransferUsesPostfixArgumentValue(t *testing.T) {
	out := transferAbstract(parseStatement("SKIPDISP X++"), abstractEnv{"X": constant(0)})
	if value := out["X"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("postfix state=%+v, want 1", value)
	}
	if value := out["RESULT"]; !value.IsConstant() || value.Min != 0 {
		t.Fatalf("SKIPDISP postfix value=%+v, want 0", value)
	}
}

func TestBuiltinMutationTargetDoesNotReevaluateIncrementedIndex(t *testing.T) {
	out := transferAbstract(parseStatement("SETBIT A:I++, 1"), abstractEnv{
		"I": constant(0), "$ARRAY:A:0": constant(0), "$ARRAY:A:1": constant(0),
	})
	if value, known := out["I"]; known && value.IsConstant() && value.Min != 1 {
		t.Fatalf("postfix index state=%+v", value)
	}
	for name := range out {
		if strings.HasPrefix(name, "$ARRAY:A:") {
			t.Fatalf("mutation retained a potentially changed target fact %q", name)
		}
	}
}

func TestUnknownIncrementConditionKeepsBothEdges(t *testing.T) {
	arena, id, ok := flowir.ParseScratchExpr("++X == 1")
	if !ok {
		t.Fatal("parse")
	}
	for _, truth := range []bool{true, false} {
		out, feasible := RefineConditionID(abstractEnv{"X": interval(0, 1)}, &arena, id, truth)
		if !feasible || out["X"] != interval(0, 1) {
			t.Fatalf("truth=%v: feasible=%v X=%+v, want unchanged [0,1]", truth, feasible, out["X"])
		}
	}
}

func TestConditionalIncrementInvalidatesAliases(t *testing.T) {
	for _, target := range []string{"X", "TARGET", "A:0", "A:F()"} {
		out := transferAbstract(parseStatement("PRINTV UNKNOWN && ++"+target), abstractEnv{
			"X": constant(0), "$ARRAY:X:0": constant(0), "ZERO": constant(0), "TARGET": constant(0),
		})
		if target == "X" {
			if _, exists := out["X"]; exists {
				t.Fatal("conditional mutation retained scalar fact")
			}
			if _, exists := out["$ARRAY:X:0"]; exists {
				t.Fatal("conditional mutation retained array alias")
			}
			if value := out["ZERO"]; !value.IsConstant() || value.Min != 0 {
				t.Fatal("conditional mutation discarded unrelated fact")
			}
		} else if value := out["ZERO"]; value.Known() {
			t.Fatalf("%s bypassed conservative invalidation", target)
		}
	}
}

func TestCBGButtonTooltipMutationInvalidatesFact(t *testing.T) {
	out := transferAbstract(parseStatement(`N = CBGSETBUTTONSPRITE(0, "a", "b", 0, 0, 1, TOSTR(++X))`), abstractEnv{"X": constant(0)})
	if value, known := out["X"]; known && value.Known() {
		t.Fatalf("tooltip mutation retained X=%+v", value)
	}
}

func TestCBGButtonUnknownPointKeepsLaterMutationFootprint(t *testing.T) {
	out := transferAbstract(parseStatement(`N = CBGSETBUTTONSPRITE(0, "a", "b", X, ++Y, 1)`), abstractEnv{"Y": constant(0)})
	if value, known := out["Y"]; known && value.Known() {
		t.Fatalf("later point mutation retained Y=%+v", value)
	}
}

func TestReaderEvaluationKeepsMutationsLocal(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   int
	}{
		{"(--USER_N)+SQRT(USER_N)", 0},
		{"SQRT(USER_N)+(--USER_N)", 1},
		{"USER_N++ + USER_N", 3},
		{"USER_N / ++USER_N", 1},
		{"(0 && ++USER_N)+USER_N", 1},
	} {
		operand := newOperandIR(tc.source)
		values := abstractEnv{"USER_N": constant(1)}
		got := EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, MapStateView{Values: values}, nil, 0)
		if !got.IsConstant() || got.Min != tc.want || values["USER_N"] != constant(1) {
			t.Errorf("%s: got %+v, want %d with input unchanged, input=%v", tc.source, got, tc.want, values)
		}
	}
}
