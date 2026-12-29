package loop

import (
	"math"
	"reflect"
	"testing"
)

func TestIntervalDomains(t *testing.T) {
	all := []Interval{{math.MinInt, math.MaxInt}}
	if got := SubtractIntervals(all, []Interval{{math.MinInt, math.MinInt}, {math.MaxInt, math.MaxInt}}); !reflect.DeepEqual(got, []Interval{{math.MinInt + 1, math.MaxInt - 1}}) {
		t.Fatalf("subtract boundaries: %v", got)
	}
	if got := ComplementIntervals([]Interval{{-1, 1}, {4, 5}}); !reflect.DeepEqual(got, []Interval{{math.MinInt, -2}, {2, 3}, {6, math.MaxInt}}) {
		t.Fatalf("complement: %v", got)
	}
	if got := IntersectIntervals([]Interval{{-5, 0}, {4, 9}}, []Interval{{-2, 5}}); !reflect.DeepEqual(got, []Interval{{-2, 0}, {4, 5}}) {
		t.Fatalf("intersection: %v", got)
	}
	if got := NormalizeIntervals([]Interval{{2, 1}, {3, 4}, {1, 3}, {8, 9}}); !reflect.DeepEqual(got, []Interval{{1, 4}, {8, 9}}) {
		t.Fatalf("normalize: %v", got)
	}
}

func TestCounterRelationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		op    string
		value int
		want  []Interval
	}{
		{"<", math.MinInt, nil},
		{">", math.MaxInt, nil},
		{"!=", math.MinInt, []Interval{{math.MinInt + 1, math.MaxInt}}},
		{"!=", math.MaxInt, []Interval{{math.MinInt, math.MaxInt - 1}}},
	} {
		got, ok := CounterRelation(tc.op, tc.value)
		if !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %d: %v, %v", tc.op, tc.value, got, ok)
		}
	}
}

func TestCounterRelationUnknownOperator(t *testing.T) {
	if _, ok := CounterRelation("??", 2); ok {
		t.Fatal("unknown relation accepted")
	}
}

func TestProgressionSliceBoundaries(t *testing.T) {
	lo, hi, ok := ProgressionSlice(math.MinInt, uint64(math.MaxInt)+1, math.MinInt, math.MaxInt)
	if !ok || lo != math.MinInt || hi != 0 {
		t.Fatalf("slice: %d, %d, %v", lo, hi, ok)
	}
	if _, _, ok := ProgressionSlice(0, 3, 1, 2); ok {
		t.Fatal("unexpected value in disjoint progression")
	}
}

func TestForProgressionSliceExhaustive(t *testing.T) {
	for base := -5; base <= 5; base++ {
		for step := uint64(1); step <= 5; step++ {
			for low := base; low <= 8; low++ {
				for high := low; high <= 8; high++ {
					var values []int
					for value := base; value <= high; value += int(step) {
						if value >= low {
							values = append(values, value)
						}
					}
					first, last, ok := ProgressionSlice(base, step, low, high)
					if ok != (len(values) > 0) || ok && (first != values[0] || last != values[len(values)-1]) {
						t.Fatalf("base=%d step=%d [%d,%d]: %d..%d/%t want %v", base, step, low, high, first, last, ok, values)
					}
				}
			}
		}
	}
	first, last, ok := ProgressionSlice(math.MinInt, uint64(math.MaxInt)+1, math.MinInt, math.MaxInt)
	if !ok || first != math.MinInt || last != 0 {
		t.Fatalf("minimum stride boundary: %d %d %t", first, last, ok)
	}
}

func FuzzForProgressionSlice(f *testing.F) {
	f.Add(-3, 0, 8, byte(2))
	f.Add(0, 1, 1, byte(3))
	f.Fuzz(func(t *testing.T, base, from, width int, rawStep byte) {
		base %= 32
		lo := base + int(uint(from)%64)
		hi := lo + int(uint(width)%64)
		step := int(rawStep%8) + 1
		first, last, ok := ProgressionSlice(base, uint64(step), lo, hi)
		var values []int
		for value := base; value <= hi; value += step {
			if value >= lo {
				values = append(values, value)
			}
		}
		if ok != (len(values) > 0) || ok && (first != values[0] || last != values[len(values)-1]) {
			t.Fatalf("%d/%d [%d,%d]: %d..%d/%t want %v", base, step, lo, hi, first, last, ok, values)
		}
	})
}

func TestSourceForBoundsRejectsInvalidRanges(t *testing.T) {
	for _, test := range []struct{ start, end, step int }{
		{0, 3, 0}, {3, 0, 1}, {0, 3, -1}, {math.MinInt, math.MaxInt, 1},
	} {
		if _, _, ok := sourceForBounds(test.start, test.end, test.step); ok {
			t.Fatalf("invalid range was accepted: %+v", test)
		}
	}
}
