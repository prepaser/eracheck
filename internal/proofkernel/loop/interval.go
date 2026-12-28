package loop

import (
	"math"
	"sort"
)

type Interval struct{ Lo, Hi int }

func NormalizeIntervals(values []Interval) []Interval {
	values = append([]Interval(nil), values...)
	sort.Slice(values, func(i, j int) bool { return values[i].Lo < values[j].Lo })
	result := values[:0]
	for _, value := range values {
		if value.Lo > value.Hi {
			continue
		}
		if len(result) > 0 && result[len(result)-1].Hi >= value.Lo {
			result[len(result)-1].Hi = max(result[len(result)-1].Hi, value.Hi)
		} else {
			result = append(result, value)
		}
	}
	return result
}

func IntersectIntervals(a, b []Interval) []Interval {
	var result []Interval
	for _, x := range a {
		for _, y := range b {
			lo, hi := max(x.Lo, y.Lo), min(x.Hi, y.Hi)
			if lo <= hi {
				result = append(result, Interval{lo, hi})
			}
		}
	}
	return NormalizeIntervals(result)
}

func SubtractIntervals(values, removed []Interval) []Interval {
	values = NormalizeIntervals(values)
	for _, remove := range NormalizeIntervals(removed) {
		var next []Interval
		for _, current := range values {
			if remove.Hi < current.Lo || remove.Lo > current.Hi {
				next = append(next, current)
				continue
			}
			if remove.Lo > current.Lo {
				next = append(next, Interval{current.Lo, remove.Lo - 1})
			}
			if remove.Hi < current.Hi {
				next = append(next, Interval{remove.Hi + 1, current.Hi})
			}
		}
		values = next
	}
	return values
}

func ComplementIntervals(values []Interval) []Interval {
	return SubtractIntervals([]Interval{{math.MinInt, math.MaxInt}}, values)
}

func CounterRelation(operator string, value int) ([]Interval, bool) {
	switch operator {
	case "==":
		return []Interval{{value, value}}, true
	case "!=":
		return ComplementIntervals([]Interval{{value, value}}), true
	case "<":
		if value == math.MinInt {
			return nil, true
		}
		return []Interval{{math.MinInt, value - 1}}, true
	case "<=":
		return []Interval{{math.MinInt, value}}, true
	case ">":
		if value == math.MaxInt {
			return nil, true
		}
		return []Interval{{value + 1, math.MaxInt}}, true
	case ">=":
		return []Interval{{value, math.MaxInt}}, true
	default:
		return nil, false
	}
}

func ProgressionSlice(base int, stride uint64, lo, hi int) (int, int, bool) {
	if stride == 0 || lo > hi || lo < base {
		return 0, 0, false
	}
	rem := (uint64(lo) - uint64(base)) % stride
	if rem != 0 {
		gap := stride - rem
		if gap > uint64(hi)-uint64(lo) {
			return 0, 0, false
		}
		lo = int(uint64(lo) + gap)
	}
	hi = int(uint64(lo) + (uint64(hi)-uint64(lo))/stride*stride)
	return lo, hi, true
}

func unsignedMagnitude(n int) uint64 {
	if n < 0 {
		return -uint64(n)
	}
	return uint64(n)
}

func FirstValue(intervals []Interval, low, high, step int) (int, bool) {
	stride := unsignedMagnitude(step)
	found, first := false, 0
	for _, interval := range intervals {
		lo, hi := max(low, interval.Lo), min(high, interval.Hi)
		if lo > hi {
			continue
		}
		lo, hi, ok := ProgressionSlice(low, stride, lo, hi)
		if !ok {
			continue
		}
		candidate := lo
		if step < 0 {
			candidate = hi
		}
		if !found || step > 0 && candidate < first || step < 0 && candidate > first {
			first, found = candidate, true
		}
	}
	return first, found
}
