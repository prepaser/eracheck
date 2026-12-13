package eval

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestNonReturningCallMustActuallyEvaluate(t *testing.T) {
	invocation := flowcall.SummaryInvocation{Target: "STOP", Site: 1}
	for source, want := range map[string]bool{
		"RETURNF GCLEAR(-1,STOP())":  false,
		"RETURNF GCLEAR(ARG,STOP())": false,
		"RETURNF GCLEAR(0,STOP())":   true,
		"RETURNF ARG && STOP()":      false,
		"RETURNF 1 && STOP()":        true,
		"RETURNF 0 !& STOP()":        false,
		"RETURNF ARG ? STOP() # 0":   false,
	} {
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		if got := InvocationMustEvaluate(ir, invocation, []flowcall.SummaryInvocation{invocation}); got != want {
			t.Errorf("%s: required=%t want=%t", source, got, want)
		}
	}
}

func TestSelfComparisonCannotRefineImpossibleBranch(t *testing.T) {
	reader := MapStateView{Values: abstractEnv{"X": interval(0, 1)}}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{source: "X<X", want: false},
		{source: "X>X", want: false},
		{source: "X<=X", want: true},
		{source: "X>=X", want: true},
		{source: "X!=X", want: false},
	} {
		arena, id, ok := flowir.ParseScratchExpr(test.source)
		if !ok {
			t.Fatalf("parse %s", test.source)
		}
		node := arena.NodeAt(id)
		got, known := SelfComparisonTruth(&arena, node, reader)
		if !known || got != test.want {
			t.Fatalf("%s: truth=%t known=%t, want %t,true", test.source, got, known, test.want)
		}
	}
	arena, id, ok := flowir.ParseScratchExpr("X<1")
	if !ok {
		t.Fatal("parse reachable condition")
	}
	out, feasible := RefineConditionID(reader.Values, &arena, id, true)
	if !feasible || !out["X"].IsConstant() || out["X"].Min != 0 {
		t.Fatalf("reachable condition refinement = %#v, feasible=%t", out, feasible)
	}
}
