package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestRangeConstantSnapshotSurvivesScopeReset(t *testing.T) {
	base := map[string]int{"LIMIT": 9, "UNUSED": 42}
	scope := CopyConstantScope(nil, base)
	scope["START"] = 2
	start, end, step := newOperandIR("START"), newOperandIR("LIMIT + MISSING"), newOperandIR("1")
	snapshot := snapshotRangeConstants(scope, flowir.OperandIR{Arena: start.arena, Expression: start.expression, Parsed: true}, flowir.OperandIR{Arena: end.arena, Expression: end.expression, Parsed: true}, flowir.OperandIR{Arena: step.arena, Expression: step.expression, Parsed: true})
	CopyConstantScope(scope, base)
	scope["LIMIT"], scope["MISSING"] = 100, 1
	if len(snapshot) != 2 || snapshot["START"] != 2 || snapshot["LIMIT"] != 9 {
		t.Fatalf("snapshot changed or retained unrelated values: %v", snapshot)
	}
	if _, known := flowir.EvalConstID(end.arena, end.expression, snapshot); known {
		t.Fatal("missing constant became known")
	}
	if base["LIMIT"] != 9 {
		t.Fatal("working scope changed the base")
	}
}

func TestRangeConstantSnapshotFallbackIsDetached(t *testing.T) {
	scope := map[string]int{"LIMIT": 9, "UNUSED": 42}
	operand := newOperandIR("ABS(LIMIT)")
	snapshot := snapshotRangeConstants(scope, flowir.OperandIR{Arena: operand.arena, Expression: operand.expression, Parsed: true})
	clear(scope)
	if len(snapshot) != 2 || snapshot["LIMIT"] != 9 {
		t.Fatalf("fallback lost independent constants: %v", snapshot)
	}
}
