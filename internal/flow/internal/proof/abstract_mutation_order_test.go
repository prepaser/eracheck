package proof

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/testsupport"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const abstractEmueraEMProfileFact = flowvalue.AbstractEmueraEMProfileFact

func transferMutable(source string, in abstractEnv) abstractEnv {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
	return testsupport.TransferAbstractIR(ir, in, nil, nil, nil, false, false, nil)
}

func evalMutable(source string, in abstractEnv) abstractValue {
	out := transferMutable("RESULT = "+source, in)
	for key := range in {
		delete(in, key)
	}
	for key, value := range out {
		in[key] = value
	}
	return out["RESULT"]
}

func evaluateExpressionMutations(source string, in abstractEnv) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
	floweval.EvaluateMutableStatementExpressions(ir, floweval.MapTransferAccess(in, ir.NamePolicy()))
}

func TestAbstractAssignmentUsesNativeDivisionOrder(t *testing.T) {
	out := transferMutable("USER_Y = USER_X++ / USER_X++", abstractEnv{
		"USER_X": constant(1),
	})
	if got := out["USER_X"]; !got.IsConstant() || got.Min != 3 {
		t.Fatalf("state = %#v; USER_X = %+v, want 3", out, got)
	}
	if got := out["USER_Y"]; !got.IsConstant() || got.Min != 2 {
		t.Fatalf("USER_Y = %+v, want 2", got)
	}
}

func TestAbstractUnaryMinusEvaluatesMutatingOperandTwice(t *testing.T) {
	state := abstractEnv{"X": constant(0)}
	value := evalMutable("-(++X)", state)
	if !value.IsConstant() || value.Min != -2 {
		t.Fatalf("value = %+v, want -2", value)
	}
	if got := state["X"]; !got.IsConstant() || got.Min != 2 {
		t.Fatalf("X = %+v, want 2", got)
	}
}

func TestAbstractUnaryMinusBoundsStatefulReplay(t *testing.T) {
	for _, test := range []struct {
		depth int
		known bool
		wantX int
	}{
		{depth: 7, known: true, wantX: 128},
		{depth: 9},
	} {
		source := strings.Repeat("-(", test.depth) + "++X" + strings.Repeat(")", test.depth)
		state := abstractEnv{"X": constant(0)}
		_ = evalMutable(source, state)
		value, tracked := state["X"]
		if test.known {
			if !tracked || !value.IsConstant() || value.Min != test.wantX {
				t.Fatalf("depth %d left X=%+v, want %d", test.depth, value, test.wantX)
			}
		} else if tracked && value.Tracked() {
			t.Fatalf("depth %d retained X=%+v after replay budget", test.depth, value)
		}
	}
}

func TestAbstractMutationBeforeReadIsApplied(t *testing.T) {
	state := abstractEnv{"X": constant(0), "Y": constant(1)}
	value := evalMutable("++X + Y", state)
	if !value.IsConstant() || value.Min != 2 {
		t.Fatalf("value = %+v, want 2", value)
	}
	if got := state["X"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("X = %+v, want 1", got)
	}
}

func TestAbstractCallEvaluatesMutatingArgumentsBeforeSummary(t *testing.T) {
	state := abstractEnv{"X": constant(0)}
	_ = evalMutable("ABS(++X)", state)
	if got := state["X"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("X = %+v, want 1", got)
	}
}

func TestAbstractCallReadsEarlierArgumentsBeforeLaterMutation(t *testing.T) {
	state := abstractEnv{"X": constant(0)}
	value := evalMutable("MIN(X, X++)", state)
	if !value.IsConstant() || value.Min != 0 {
		t.Fatalf("value = %+v, want 0", value)
	}
	if got := state["X"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("X = %+v, want 1", got)
	}
}

func TestAbstractCallEvaluatesOnlyReachedMutationArguments(t *testing.T) {
	for _, test := range []struct {
		source string
		want   int
	}{
		{`HTML_STRINGLINES("", ++X)`, 0},
		{`ENCODETOUNI("", ++X)`, 0},
		{`ENCODETOUNI("xy", ++X)`, 1},
		{`ALLSAMES(1, 2, ++X)`, 0},
		{`ALLSAMES(1, 1, ++X)`, 1},
		{`ALLSAMES(0, ++X, ++X)`, 1},
		{`ALLSAMES(1, ++X, ++X)`, 2},
	} {
		t.Run(test.source, func(t *testing.T) {
			state := abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}
			_ = evalMutable(test.source, state)
			if got := state["X"]; !got.IsConstant() || got.Min != test.want {
				t.Fatalf("X = %+v, want %d", got, test.want)
			}
		})
	}
}

func TestHTMLStringLinesDoesNotRetainRepeatedWidthMutation(t *testing.T) {
	state := abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}
	_ = evalMutable(`HTML_STRINGLINES("<br><br>", ++X)`, state)
	if state["X"].Tracked() {
		t.Fatalf("repeated width evaluation retained X=%+v", state["X"])
	}
}

func TestHTMLSubstringEvaluatesWidthOnce(t *testing.T) {
	state := abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}
	evaluateExpressionMutations(`RETURNF HTML_SUBSTRING("text", ++X)`, state)
	if got := state["X"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("HTML_SUBSTRING width state = %+v, want 1", got)
	}
}

func TestRegexpMatchEvaluatesCountSelectorOnce(t *testing.T) {
	state := abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}
	_ = evalMutable(`REGEXPMATCH("a", "a", COUNTS:X++, OUT)`, state)
	if got := state["X"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("REGEXPMATCH count selector state = %+v, want 1", got)
	}
}

func TestAbstractUnknownCallInvalidatesMutationFacts(t *testing.T) {
	state := abstractEnv{"X": constant(0), "Y": constant(1)}
	_ = evalMutable("UNKNOWN(++X)", state)
	if state["X"].Tracked() || state["Y"].Tracked() {
		t.Fatalf("unknown call retained mutable facts: %#v", state)
	}
}

func TestAbstractSelectAndCaseEvaluateMutations(t *testing.T) {
	for _, source := range []string{"SELECTCASE X++", "CASE X++"} {
		t.Run(source, func(t *testing.T) {
			state := abstractEnv{"X": constant(0)}
			out := transferMutable(source, state)
			if source == "CASE X++" {
				if got := out["X"]; !got.Known() || got.Min != 0 || got.Max != 1 {
					t.Fatalf("%s left X=%+v, want [0,1]", source, got)
				}
				return
			}
			if got := out["X"]; !got.IsConstant() || got.Min != 1 {
				t.Fatalf("%s left X=%+v, want 1", source, got)
			}
		})
	}
}

func TestForMutationIsNotReplayedDuringRangeRefinement(t *testing.T) {
	in := abstractEnv{"X": constant(1)}
	out, feasible := floweval.RefineForEdgeIR(in, flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("FOR I, X++, 4")), true)
	if !feasible || out["I"].Tracked() {
		t.Fatalf("refined state = %#v, feasible = %v; mutating bounds must stay unrefined", out, feasible)
	}
}
