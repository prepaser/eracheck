package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func evalConstCondition(source string, consts map[string]int) (int, bool) {
	arena, id, ok := flowir.ParseScratchExpr(source)
	if !ok {
		return 0, false
	}
	return EvalConstConditionID(&arena, id, consts)
}

func excludedDomain(low, high int, excluded map[int]bool) bool {
	if low > high {
		return true
	}
	count := 0
	for value := range excluded {
		if value >= low && value <= high {
			count++
		}
	}
	return uint64(high)-uint64(low) < uint64(count)
}

type rangeHalfspace struct {
	lower bool
	bound int
	empty bool
	all   bool
}

func complementaryRangeOr(left, right rangeHalfspace) (int, bool) {
	if left.all || right.all {
		return 1, true
	}
	if left.empty || right.empty || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedHalfspaces(left, right)
	if lower.bound <= upper.bound || upper.bound != flowir.IntMax() && lower.bound == upper.bound+1 {
		return 1, true
	}
	return 0, false
}

func complementaryRangeAnd(left, right rangeHalfspace) (int, bool) {
	if left.empty || right.empty {
		return 0, true
	}
	if left.all || right.all || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedHalfspaces(left, right)
	if lower.bound > upper.bound {
		return 0, true
	}
	return 0, false
}

func orderedHalfspaces(left, right rangeHalfspace) (rangeHalfspace, rangeHalfspace) {
	if left.lower {
		return left, right
	}
	return right, left
}

func newRangeHalfspace(op string, bound int) rangeHalfspace {
	halfspace := rangeHalfspace{}
	switch op {
	case ">=":
		halfspace.lower, halfspace.bound = true, bound
	case ">":
		halfspace.lower = true
		if bound == flowir.IntMax() {
			halfspace.empty = true
		} else {
			halfspace.bound = bound + 1
		}
	case "<=":
		halfspace.bound = bound
	case "<":
		if bound == flowir.IntMin() {
			halfspace.empty = true
		} else {
			halfspace.bound = bound - 1
		}
	}
	if halfspace.lower && halfspace.bound == flowir.IntMin() || !halfspace.lower && halfspace.bound == flowir.IntMax() {
		halfspace.all = true
	}
	return halfspace
}
