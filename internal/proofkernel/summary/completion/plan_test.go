package completion

import (
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"testing"
)

func TestRiskCoverageNormalCompletionBoundPlanEdges(t *testing.T) {
	plan := &Plan{name: "F", targets: []string{"ARG", "OPTION"}, kinds: []value.ValueKind{value.IntegerValue, value.IntegerValue}, refs: []bool{false, false}, defaults: []string{"", "2"}, optional: []bool{false, true}, constants: map[string]int{"LIMIT": 3}, bounds: [][3]string{{"0", "LIMIT", "1"}}}
	if !plan.Certifies([]value.Value{value.Constant(1)}) {
		t.Fatal("valid bound plan was rejected")
	}
	for name, actuals := range map[string][]value.Value{"too many": {value.Constant(1), value.Constant(2), value.Constant(3)}, "string": {value.String("x")}, "interval": {value.Interval(1, 2)}} {
		if plan.Certifies(actuals) {
			t.Fatalf("invalid actuals accepted: %s", name)
		}
	}
	digest := plan.Digest()
	plan.bounds[0][1] = "LIMIT + 1"
	if plan.Digest() == digest {
		t.Fatal("mutated call-bound plan retained its digest")
	}
	plan.bounds[0][1] = "LIMIT"
	plan.defaults[1] = "UNKNOWN"
	if plan.Certifies([]value.Value{value.Constant(1)}) {
		t.Fatal("unknown default was accepted")
	}
	plan.defaults[1] = "2"
	plan.bounds[0][2] = "0"
	if !plan.Certifies([]value.Value{value.Constant(1)}) {
		t.Fatal("empty zero-step bound was rejected")
	}
	plan.bounds[0][2] = "2"
	plan.constants["LIMIT"] = int(^uint(0) >> 1)
	if plan.Certifies([]value.Value{value.Constant(1)}) {
		t.Fatal("overflowing bound was accepted")
	}
	if plan.Digest() == ([32]byte{}) {
		t.Fatal("bound plan digest was empty")
	}
}
