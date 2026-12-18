package cfg

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestJoinWidenEnvInPlaceMatchesAllocatedJoin(t *testing.T) {
	facts := flowvalue.Env{"$SUMMARY:F": flowvalue.StringConstant("ARG")}
	left := flowvalue.WithAbstractFacts(flowvalue.Env{
		"A": flowvalue.Constant(1), "B": flowvalue.Interval(1, 2),
	}, facts)
	right := flowvalue.WithAbstractFacts(flowvalue.Env{
		"A": flowvalue.Constant(1), "B": flowvalue.Interval(2, 3), "C": flowvalue.Constant(4),
	}, facts)
	var wantWidening, gotWidening FactWideningTracker
	want := wantWidening.Env(3, left, flowvalue.JoinEnv(left, right))
	got := flowvalue.CloneEnv(left)
	if !joinWidenEnvInPlace(&gotWidening, 3, got, right, policy.DefaultNamePolicy()) {
		t.Fatal("changed join reported no change")
	}
	if !flowvalue.EqualEnv(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if _, ok := got["C"]; ok {
		t.Fatal("right-only fact survived owned join")
	}
}
