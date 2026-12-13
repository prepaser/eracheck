package proof

import (
	"strings"
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBreakAdvancesForAndRepeatCounters(t *testing.T) {
	for _, test := range []struct {
		name, source, end, fact string
		before                  flowvalue.Env
		want                    int
	}{
		{name: "for", source: "FOR I, 0, 4", end: "NEXT", fact: "I", before: flowvalue.Env{"I": flowvalue.Interval(0, 3)}, want: 1},
		{name: "for negative step", source: "FOR I, 8, 0, -2", end: "NEXT", fact: "I", before: flowvalue.Env{"I": flowvalue.Interval(2, 8)}, want: 6},
		{name: "repeat", source: "REPEAT 3", end: "REND", fact: "COUNT", before: flowvalue.Env{"COUNT": flowvalue.Constant(0)}, want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode(test.source), cfgPrivateProofNode("BREAK"), cfgPrivateProofNode(test.end)}
			after := flowvalue.Env{}
			preserveForCounterExitState(nodes, 1, floweval.MapStateView{Values: test.before}, floweval.MapStateAccess(after), nil, nil)
			value, ok := floweval.MapStateAccess(after).LookupFact(flowstate.NewFactKey(test.fact))
			if !ok || !value.IsConstant() || value.Min != test.want {
				t.Fatalf("counter after BREAK = %#v, %v; want %d", value, ok, test.want)
			}
		})
	}
}

func TestBreakDoesNotAdvanceWhileOrDo(t *testing.T) {
	for _, header := range []string{"WHILE 1", "DO"} {
		t.Run(header, func(t *testing.T) {
			end := "WEND"
			if header == "DO" {
				end = "LOOP"
			}
			nodes := []flowcfg.Node{cfgPrivateProofNode(header), cfgPrivateProofNode("BREAK"), cfgPrivateProofNode(end)}
			after := flowvalue.Env{}
			before := flowvalue.Env{"COUNT": flowvalue.Constant(0)}
			preserveForCounterExitState(nodes, 1, floweval.MapStateView{Values: before}, floweval.MapStateAccess(after), nil, nil)
			value, _ := floweval.MapStateAccess(after).LookupFact(flowstate.NewFactKey("COUNT"))
			if value.IsConstant() && value.Min != 0 {
				t.Fatalf("non-counted loop advanced COUNT: %#v", value)
			}
		})
	}
}

func TestBreakInvalidatesCurrentCounterElement(t *testing.T) {
	for _, test := range []struct {
		name     string
		selector flowvalue.Value
		keepZero bool
		keepOne  bool
	}{
		{name: "known other element", selector: flowvalue.Constant(1), keepZero: true},
		{name: "unchanged element", selector: flowvalue.Constant(0), keepOne: true},
		{name: "unknown element", selector: flowvalue.Unknown()},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode("FOR USER_A:USER_I, 0, 2"), cfgPrivateProofNode("BREAK"), cfgPrivateProofNode("NEXT")}
			before := flowvalue.Env{"USER_I": test.selector, "$ARRAY:USER_A:0": flowvalue.Constant(0), "$ARRAY:USER_A:1": flowvalue.Constant(9)}
			after := flowvalue.CloneEnv(before)
			preserveForCounterExitState(nodes, 1, floweval.MapStateView{Values: before}, floweval.MapStateAccess(after), nil, nil)
			if _, found := after["$ARRAY:USER_A:1"]; found != test.keepOne {
				t.Fatalf("element one preserved = %t, want %t", found, test.keepOne)
			}
			if _, found := after["$ARRAY:USER_A:0"]; found != test.keepZero {
				t.Fatalf("element zero preserved = %t, want %t", found, test.keepZero)
			}
		})
	}
}

func TestForLineagePreservesUnaryRemainderPrecedence(t *testing.T) {
	for _, test := range []struct {
		header string
		want   int
	}{
		{"FOR I, 10, 0, -3", -3},
		{"FOR I, 0, 10, 3", 3},
	} {
		t.Run(test.header, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode(test.header), cfgPrivateProofNode("IF I < 0"), cfgPrivateProofNode("ENDIF"), cfgPrivateProofNode("NEXT")}
			state := floweval.MapStateView{Values: flowvalue.Env{"I": flowvalue.Interval(0, 9)}}
			witness := (runtimeFactLineageVerifier{nodes: nodes}).ForRangeWitness(0, 3, "I", state, nil)
			if witness == nil || !strings.Contains(witness.Header, "FOR I") {
				t.Fatalf("range witness = %#v", witness)
			}
			value, ok := pkexpr.Verify(witness.Step)
			if !ok || !value.Constant() || value.Min != test.want {
				t.Fatalf("step certificate = %#v, want %d", witness.Step, test.want)
			}
		})
	}
}

func TestFinalForCounterTraceAfterNext(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("FOR I, 0, 3"), cfgPrivateProofNode("NEXT"), cfgPrivateProofNode("A:I = 0")}
	verifier := runtimeFactLineageVerifier{nodes: nodes}
	state := floweval.MapStateView{Values: flowvalue.Env{"I": flowvalue.Constant(3)}}
	trace, ok := verifier.FinalForCounterTrace(2, state, "I")
	if !ok || trace.Value != pkvalue.Constant(3) {
		t.Fatalf("final counter trace = %#v, %v", trace, ok)
	}
}
