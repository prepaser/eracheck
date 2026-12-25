package proof

import (
	"strings"
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSequentialDiagnosticExpressionEvaluation(t *testing.T) {
	tests := []struct {
		source        string
		initial, want int
		indexes       []int
	}{
		{"++USER_X" + strings.Repeat(" + 0", 6) + " + USER_A:USER_X", 0, 1, []int{1}},
		{"-(++USER_X) + USER_A:USER_X", 0, 2, []int{2}},
		{"(++USER_X) && USER_A:USER_X", -1, 0, nil},
		{"(++USER_X) ? USER_A:1 # USER_A:2", -1, 0, []int{2}},
	}
	for _, test := range tests {
		t.Run(test.source, func(t *testing.T) {
			arena, id, ok := flowir.ParseScratchExpr(test.source)
			if !ok {
				t.Fatal("parse failed")
			}
			state := cloneSequentialDiagnosticState(floweval.MapStateView{Values: flowvalue.Env{"USER_X": flowvalue.Constant(test.initial)}})
			var memo *floweval.AbstractEvaluationMemo
			var indexes []int
			walkSequentialExpressionArrays(&arena, id, state, &memo, nil, 0, func(_ model.ExprNode, _ model.ExprID, value flowvalue.Value) {
				if !value.IsConstant() {
					t.Fatalf("index is unknown: %+v", value)
				}
				indexes = append(indexes, value.Min)
			})
			applySequentialDiagnosticExpression(&arena, id, state, &memo, nil, 0)
			value, found := state.LookupFact(flowstate.NewFactKey("USER_X"))
			if !found || !value.IsConstant() || value.Min != test.want {
				t.Fatalf("USER_X = %+v, want %d", value, test.want)
			}
			if len(indexes) != len(test.indexes) {
				t.Fatalf("indexes = %v, want %v", indexes, test.indexes)
			}
			for i := range indexes {
				if indexes[i] != test.indexes[i] {
					t.Fatalf("indexes = %v, want %v", indexes, test.indexes)
				}
			}
		})
	}
}

func TestSequentialUnsafeCallCacheTracksState(t *testing.T) {
	arena, id, ok := flowir.ParseScratchExpr("ALLSAMES(USER_X, 0, USER_FN())")
	if !ok {
		t.Fatal("parse failed")
	}
	key := flowstate.NewFactKey("USER_X")
	state := cloneSequentialDiagnosticState(floweval.MapStateView{Values: flowvalue.Env{key.Name: flowvalue.Constant(1)}})
	state.unsafeArena = &arena
	state.unsafeCalls = make(map[model.ExprID]bool)
	if floweval.ExpressionHasUnsafeCallMemo(&arena, id, state, state.unsafeCalls) {
		t.Fatal("skipped call classified as unsafe")
	}
	state.SetFact(key, flowvalue.Constant(0))
	var memo *floweval.AbstractEvaluationMemo
	applySequentialDiagnosticExpression(&arena, id, state, &memo, nil, 0)
	if !state.mutated {
		t.Fatal("state change did not invalidate argument reachability")
	}
}

func TestSequentialDiagnosticSnapshotsAreIndependent(t *testing.T) {
	key := flowstate.NewFactKey("USER_X")
	initial := floweval.MapStateView{Values: flowvalue.Env{key.Name: flowvalue.Constant(0)}}
	small := floweval.NewSmallStateWithAuthority(initial.Values, nil, initial.NamePolicy)
	for _, base := range []flowstate.Reader{initial, &small} {
		state := cloneSequentialDiagnosticState(base)
		before := cloneSequentialDiagnosticState(state)
		state.SetFact(key, flowvalue.Constant(1))
		after := cloneSequentialDiagnosticState(state)
		state.SetFact(key, flowvalue.Constant(2))
		if got, ok := after.LookupFact(key); !ok || !got.IsConstant() || got.Min != 1 {
			t.Fatalf("%T snapshot changed with its source: %+v, %t", base, got, ok)
		}
		after.DeleteFact(key)
		for _, test := range []struct {
			reader flowstate.Reader
			want   int
		}{{base, 0}, {before, 0}, {state, 2}} {
			got, ok := test.reader.LookupFact(key)
			if !ok || !got.IsConstant() || got.Min != test.want {
				t.Fatalf("%T snapshot = %+v, %t; want %d", base, got, ok, test.want)
			}
		}
		if _, ok := after.LookupFact(key); ok {
			t.Fatalf("%T deleted snapshot fact remains visible", base)
		}
	}
}

func TestSequentialDiagnosticRejectsSharedExpressionNodes(t *testing.T) {
	arena := flowir.NewExprArena()
	increment, ok := flowir.ParseExprInto(arena, "++USER_X")
	if !ok {
		t.Fatal("parse")
	}
	root := arena.Add(model.ExprNode{Kind: model.ExprBinary, Data: uint64(arena.InternSymbol("+")), Left: increment, Right: increment})
	state := cloneSequentialDiagnosticState(floweval.MapStateView{Values: flowvalue.Env{"USER_X": flowvalue.Constant(0)}})
	var memo *floweval.AbstractEvaluationMemo
	if walkSequentialExpressionArrays(arena, root, state, &memo, nil, 0, func(model.ExprNode, model.ExprID, flowvalue.Value) {
		t.Fatal("visited an unauthenticated shared expression")
	}) {
		t.Fatal("shared expression nodes accepted for sequential evaluation")
	}
	if value, found := state.LookupFact(flowstate.NewFactKey("USER_X")); found && value.Tracked() {
		t.Fatalf("mutable state was retained: %+v", value)
	}
	if value := applySequentialDiagnosticExpression(arena, root, state, &memo, nil, 0); value.Tracked() {
		t.Fatalf("shared expression was evaluated after rejection: %+v", value)
	}
}

func TestSequentialExpressionTreeRejectsMissingOperands(t *testing.T) {
	arena := flowir.NewExprArena()
	one := arena.Add(model.ExprNode{Kind: model.ExprInteger, Data: 1})
	for _, node := range []model.ExprNode{
		{Kind: model.ExprUnary},
		{Kind: model.ExprBinary, Left: one},
		{Kind: model.ExprConditional, Left: one, Right: one},
		{Kind: model.ExprCall, Left: 20, Count: 1},
	} {
		id := arena.Add(node)
		if sequentialExpressionTree(arena, id) {
			t.Fatalf("incomplete expression accepted: %+v", node)
		}
	}
	literal := func(s string) model.ExprID {
		return arena.Add(model.ExprNode{Kind: model.ExprString, Data: uint64(arena.InternSymbol(s))})
	}
	start, n := arena.Store.AddArgs([]model.ExprID{literal("<r/>"), literal("/r"), 0, one})
	call := arena.Add(model.ExprNode{Kind: model.ExprCall, Data: uint64(arena.InternSymbol("XML_GET")), Left: model.ExprID(start), Count: uint16(n)})
	if !sequentialExpressionTree(arena, call) {
		t.Fatal("omitted call argument rejected")
	}
	cycle := arena.Add(model.ExprNode{Kind: model.ExprUnary, Left: model.ExprID(arena.NodeCount())})
	if sequentialExpressionTree(arena, cycle) {
		t.Fatal("cyclic expression accepted")
	}
}
