package engine

import (
	"math"
	"testing"
)

func TestSourceExpressionRejectsMalformedAndOverflowedRanges(t *testing.T) {
	if _, ok := sourceCheckedAdd(math.MaxInt, 1); ok {
		t.Fatal("positive integer overflow was accepted")
	}
	if _, ok := sourceCheckedAdd(math.MinInt, -1); ok {
		t.Fatal("negative integer overflow was accepted")
	}
	for _, test := range []struct {
		start, end, step int
	}{
		{start: 0, end: 3, step: 0},
		{start: 3, end: 0, step: 1},
		{start: 0, end: 3, step: -1},
		{start: math.MinInt, end: math.MaxInt, step: 1},
	} {
		if _, _, ok := sourceForBounds(test.start, test.end, test.step); ok {
			t.Fatalf("invalid range was accepted: %+v", test)
		}
	}
	for _, source := range []string{"A +", "A(", "A + (1"} {
		if _, ok := SourceExpressionIdentifiers(source); ok {
			t.Fatalf("malformed source expression was accepted: %q", source)
		}
	}
}
