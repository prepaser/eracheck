package loop

import (
	"math"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestRegionPredicateCorrelatesOffsets(t *testing.T) {
	names := policy.DefaultNamePolicy()
	gate := ReturnRegionsGate{name: "F", policy: names, regions: []ReturnRegion{{Min: math.MinInt, Max: 0, Value: value.Constant(0)}, {Min: 1, Max: math.MaxInt, Value: value.Constant(1)}}}
	ref, ok := syntax.Parse(syntax.NewArena(), "F(I) == 0 && F(I + 1) == 1", names, policy.DefaultSyntaxPolicy())
	if !ok || !regionPredicateValid(ref, gate, "I") {
		t.Fatal("predicate rejected")
	}
	offsets, ok := regionPredicateOffsets(ref, gate, "I")
	if !ok || len(offsets) != 2 {
		t.Fatalf("offsets: %v, %v", offsets, ok)
	}
	selected, ok := returnRegionSelectedIntervals(ref, gate, "I", -3, 3, offsets)
	if !ok || len(selected) != 1 || selected[0] != (returnRegionInterval{0, 0}) {
		t.Fatalf("intervals: %v, %v", selected, ok)
	}
	if _, ok := returnRegionSelectedIntervals(ref, gate, "I", math.MaxInt-1, math.MaxInt, offsets); ok {
		t.Fatal("accepted overflowing offset")
	}
}

func TestRegionPredicateShortCircuit(t *testing.T) {
	names := policy.DefaultNamePolicy()
	gate := ReturnRegionsGate{name: "F", policy: names}
	ref, ok := syntax.Parse(syntax.NewArena(), "F(I) == 0 || F(I + 1) == 1", names, policy.DefaultSyntaxPolicy())
	if !ok || !regionPredicateValid(ref, gate, "I") {
		t.Fatal("predicate rejected")
	}
	calls := 0
	selected, ok := regionPredicateValues(ref, "I", func(offset int) (value.Value, bool) { calls++; return value.Constant(0), offset == 0 })
	if !ok || !selected || calls != 1 {
		t.Fatalf("selected=%v ok=%v calls=%d", selected, ok, calls)
	}
}

func TestRegionPredicateUsesSourcePolicyForEvaluation(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	gate := ReturnRegionsGate{name: "F", policy: policy.DefaultNamePolicy()}
	ref, ok := syntax.Parse(syntax.NewArena(), "F(i) == 1", names, policy.DefaultSyntaxPolicy())
	if !ok || !regionPredicateValid(ref, gate, "I") {
		t.Fatal("gate policy should match the counter")
	}
	_, ok = regionPredicateValues(ref, "I", func(int) (value.Value, bool) { return value.Constant(1), true })
	if ok {
		t.Fatal("source policy must distinguish the counter")
	}
}
