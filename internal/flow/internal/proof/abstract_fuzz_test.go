package proof

import (
	"fmt"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/testsupport"

	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func orderedTest(a, b int) (int, int) {
	if a > b {
		return b, a
	}
	return a, b
}

func transferTestCall(source string, in flowvalue.Env, effects map[string]flowcall.Summary, target, argument string) flowvalue.Env {
	node := cfgPrivateProofNode(source)
	arena := flowir.NewExprArena()
	invocation := flowcall.SummaryInvocation{Target: target, Args: []string{argument}, Actuals: floweval.TypedActualsIn(arena, []string{argument}), DefinitelyPresent: true}
	transfer := floweval.StateTransfer{Plan: node.Plan(), Statement: flowcfg.CfgNodeIR(node), Effects: effects, Invocations: []flowcall.SummaryInvocation{invocation}, HadInvocations: true, CallNames: []string{target}, Cached: true, InvocationsPrepared: true}
	out, _ := transfer.ApplyMap(in, false, flowcfg.CfgNodeIR(node).NamePolicy(), nil)
	return out
}

func certifiedRefSummary(summary flowcall.Summary) flowcall.Summary {
	summary.Certified |= flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects |
		flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint
	return summary
}

func FuzzAbstractBinaryIntervals(f *testing.F) {
	for _, seed := range [][5]int8{{-3, 3, -3, 3, 0}, {-1, 0, 0, 1, 3}, {0, 0, 0, 0, 8}, {-8, -2, 2, 8, 13}} {
		f.Add(seed[0], seed[1], seed[2], seed[3], seed[4])
	}
	ops := []string{"+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&&", "||", "^^", "!&", "!|"}
	f.Fuzz(func(t *testing.T, a, b, c, d, selected int8) {
		leftMin, leftMax := orderedTest(int(a), int(b))
		rightMin, rightMax := orderedTest(int(c), int(d))
		got := floweval.EvalAbstractBinary(ops[int(uint8(selected))%len(ops)], flowvalue.Interval(leftMin, leftMax), flowvalue.Interval(rightMin, rightMax))
		if !got.Known() {
			return
		}
		for left := leftMin; left <= leftMax; left++ {
			for right := rightMin; right <= rightMax; right++ {
				actual, ok := flowir.EvalBinary(ops[int(uint8(selected))%len(ops)], left, right)
				if ok && (actual < got.Min || actual > got.Max) {
					t.Fatalf("%d..%d %s %d..%d produced %d outside %d..%d", leftMin, leftMax, ops[int(uint8(selected))%len(ops)], rightMin, rightMax, actual, got.Min, got.Max)
				}
			}
		}
	})
}

func FuzzAbstractJoinContainsInputs(f *testing.F) {
	f.Add(int8(-3), int8(1), int8(0), int8(4))
	f.Add(int8(0), int8(0), int8(0), int8(0))
	f.Fuzz(func(t *testing.T, a, b, c, d int8) {
		leftMin, leftMax := orderedTest(int(a), int(b))
		rightMin, rightMax := orderedTest(int(c), int(d))
		got := flowvalue.JoinValue(flowvalue.Interval(leftMin, leftMax), flowvalue.Interval(rightMin, rightMax))
		if !got.Known() || got.Min > leftMin || got.Min > rightMin || got.Max < leftMax || got.Max < rightMax {
			t.Fatalf("join(%d..%d, %d..%d) = %+v", leftMin, leftMax, rightMin, rightMax, got)
		}
	})
}

func FuzzUnknownCallInvalidatesOnlyMutableFacts(f *testing.F) {
	f.Add(uint64(0), int8(0))
	f.Add(uint64(42), int8(-7))
	f.Fuzz(func(t *testing.T, id uint64, value int8) {
		name := fmt.Sprintf("V_%X", id)
		in := flowvalue.Env{name: flowvalue.Constant(int(value)), "$FUNC:KNOWN": flowvalue.Constant(1), "$PUREFUNC:P": flowvalue.Constant(1), "$CONTEXT:C": flowvalue.Constant(1)}
		out := testsupport.TransferAbstractIR(flowcfg.CfgNodeIR(cfgPrivateProofNode("CALL UNKNOWN")), in, nil, nil, []string{"UNKNOWN"}, true, false, nil)
		if _, ok := out[name]; ok {
			t.Fatalf("unknown call retained mutable fact %q", name)
		}
		for _, immutable := range []string{"$FUNC:KNOWN", "$PUREFUNC:P", "$CONTEXT:C"} {
			if value, ok := out[immutable]; !ok || !value.IsConstant() {
				t.Fatalf("unknown call discarded immutable fact %q", immutable)
			}
		}
	})
}

func FuzzFunctionEffectRefSubstitution(f *testing.F) {
	f.Add(uint64(0), false)
	f.Add(uint64(42), true)
	f.Fuzz(func(t *testing.T, id uint64, array bool) {
		name := fmt.Sprintf("REF_%X", id)
		other := name + "_OTHER"
		in := flowvalue.Env{name: flowvalue.Constant(1), "$ARRAY:" + name + ":0": flowvalue.Constant(2), other: flowvalue.Constant(3)}
		arg := name
		if array {
			arg += ":0"
		}
		summary := certifiedRefSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, MayReturn: true})
		out := transferTestCall("CALL MUTATE("+arg+")", in, map[string]flowcall.Summary{"MUTATE": summary}, "MUTATE", arg)
		if _, ok := out[other]; !ok {
			t.Fatalf("REF substitution discarded unrelated fact %q", other)
		}
		if array {
			if _, ok := out["$ARRAY:"+name+":0"]; ok {
				t.Fatalf("array REF fact survived: %#v", out)
			}
		} else if _, ok := out[name]; ok {
			t.Fatalf("scalar REF fact survived: %#v", out)
		}
	})
}

func FuzzExactRefElementInvalidation(f *testing.F) {
	f.Add(uint8(0), uint8(1))
	f.Add(uint8(4), uint8(4))
	f.Fuzz(func(t *testing.T, selected, sibling uint8) {
		target, other := int(selected%8), int(sibling%8)
		if other == target {
			other = (other + 1) % 8
		}
		in := flowvalue.Env{fmt.Sprintf("$ARRAY:A:%d", target): flowvalue.Constant(1), fmt.Sprintf("$ARRAY:A:%d", other): flowvalue.Constant(2), "UNRELATED": flowvalue.Constant(3)}
		summary := certifiedRefSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {fmt.Sprintf(":%d", target): true}}, MayReturn: true})
		out := transferTestCall("CALL MUTATE(A)", in, map[string]flowcall.Summary{"MUTATE": summary}, "MUTATE", "A")
		if _, ok := out[fmt.Sprintf("$ARRAY:A:%d", target)]; ok {
			t.Fatalf("written element survived: %#v", out)
		}
		if !out[fmt.Sprintf("$ARRAY:A:%d", other)].IsConstant() {
			t.Fatalf("sibling element was discarded: %#v", out)
		}
		if !out["UNRELATED"].IsConstant() {
			t.Fatalf("unrelated fact was discarded: %#v", out)
		}
	})
}

func TestSelectiveResourceInvalidation(t *testing.T) {
	for _, test := range []struct {
		name        string
		effect      contracts.EffectMask
		invalidated []string
	}{
		{"map", contracts.EffectMap, []string{"MAP"}},
		{"xml", contracts.EffectXML, []string{"XML"}},
		{"data table", contracts.EffectDataTable, []string{"DT"}},
		{"graphics", contracts.EffectGraphics, []string{"GRAPHICS", "SPRITE", "SPRITEANIME"}},
		{"sprite", contracts.EffectSprite, []string{"SPRITE", "SPRITEANIME"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			in := flowvalue.Env{"X": flowvalue.Constant(1)}
			prefixes := []string{"MAP", "XML", "DT", "GRAPHICS", "SPRITE", "SPRITEANIME"}
			for _, prefix := range prefixes {
				in["$STATE:"+prefix+":id"] = flowvalue.Constant(1)
			}
			out := flowvalue.CloneEnv(in)
			floweval.ClearBuiltinInvocationStateView(floweval.MapStateAccess(out), flowcall.SummaryInvocation{Target: "RESOURCE_EFFECT", BuiltinEffect: test.effect})
			for _, prefix := range prefixes {
				_, retained := out["$STATE:"+prefix+":id"]
				if retained == slices.Contains(test.invalidated, prefix) {
					t.Fatalf("effect %v produced %#v", test.effect, out)
				}
			}
			if !out["X"].IsConstant() {
				t.Fatalf("resource effect discarded scalar fact: %#v", out)
			}
		})
	}
}

func FuzzExactForRangeLast(f *testing.F) {
	f.Add(int16(-10), int16(10), int8(3))
	f.Add(int16(10), int16(-10), int8(-3))
	f.Fuzz(func(t *testing.T, rawStart, rawEnd int16, rawStep int8) {
		start, end, step := int(rawStart), int(rawEnd), int(rawStep)
		if step == 0 {
			return
		}
		want, valid := 0, false
		for value := start; step > 0 && value < end || step < 0 && value > end; value += step {
			want, valid = value, true
		}
		got, ok := floweval.ExactForRangeLast(start, end, step)
		if ok != valid || ok && got != want {
			t.Fatalf("last(%d, %d, %d) = %d, %t; want %d, %t", start, end, step, got, ok, want, valid)
		}
	})
}

func FuzzComparisonCaseRanges(f *testing.F) {
	f.Add(int8(0), uint8(0))
	f.Add(int8(-5), uint8(4))
	operators := []string{"=", "!=", "<", "<=", ">", ">="}
	f.Fuzz(func(t *testing.T, raw int8, selected uint8) {
		value := int(raw)
		arena := flowir.NewExprArena()
		id := flowir.NewOperandIRIn(arena, fmt.Sprintf("%d", value))
		clause := flowir.CaseClauseIR{Comparison: true, Operator: operators[int(selected)%len(operators)], Values: []flowir.OperandIR{id}}
		for candidate := -128; candidate <= 127; candidate++ {
			got, known := flowcfg.CaseClausesMatch([]flowir.CaseClauseIR{clause}, candidate)
			if !known {
				t.Fatalf("%s %d was not normalized", clause.Operator, value)
			}
			if got != testSwitchCaseComparison(clause.Operator, candidate, value) {
				t.Fatalf("%d %s %d: %v, want %v", candidate, clause.Operator, value, got, testSwitchCaseComparison(clause.Operator, candidate, value))
			}
		}
	})
}

func testSwitchCaseComparison(op string, left, right int) bool {
	switch op {
	case "=", "==":
		return left == right
	case "!=":
		return left != right
	case "<":
		return left < right
	case "<=":
		return left <= right
	case ">":
		return left > right
	case ">=":
		return left >= right
	}
	return false
}

func TestAbstractLoopWideningTerminates(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("X = X + 1"), {}}
	states := propagateAbstractCFG(nodes, []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(0, 1), {}}, flowvalue.Env{"X": flowvalue.Constant(0)})
	if states[1] == nil {
		t.Fatal("loop exit was not reached")
	}
	if _, ok := states[1]["X"]; ok {
		t.Fatalf("widening retained an unbounded loop value: %#v", states[1])
	}
}
