package engine

import value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

func cloneStringSummaryValues(source map[string]value2.Value) map[string]value2.Value {
	out := make(map[string]value2.Value, len(source))
	for name, value := range source {
		out[name] = value
	}
	return out
}

func cloneStringSummaryKnown(source map[string]bool) map[string]bool {
	out := make(map[string]bool, len(source))
	for name, known := range source {
		out[name] = known
	}
	return out
}

func cloneNestedSummaryValues(source map[int]map[string]value2.Value) map[int]map[string]value2.Value {
	out := make(map[int]map[string]value2.Value, len(source))
	for index, values := range source {
		out[index] = cloneStringSummaryValues(values)
	}
	return out
}

func sameStringSummaryValues(left, right map[string]value2.Value) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}

func sameStringSummaryKnown(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}

func sameNestedSummaryValues(left, right map[int]map[string]value2.Value) bool {
	if len(left) != len(right) {
		return false
	}
	for index, values := range left {
		if !sameStringSummaryValues(values, right[index]) {
			return false
		}
	}
	return true
}

func sameNestedSummaryKnown(left, right map[int]map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for index, values := range left {
		if !sameStringSummaryKnown(values, right[index]) {
			return false
		}
	}
	return true
}

func cloneDetailedValues(source summaryDetailedValues) summaryDetailedValues {
	return summaryDetailedValues{
		refElements: cloneNestedSummaryValues(source.refElements),
		globals:     cloneStringSummaryValues(source.globals),
	}
}

func intersectDetailedValues(left, right summaryDetailedValues) summaryDetailedValues {
	out := summaryDetailedValues{
		refElements: map[int]map[string]value2.Value{},
		globals:     map[string]value2.Value{},
	}
	for index, values := range left.refElements {
		for suffix, value := range values {
			if right.refElements[index][suffix] == value {
				if out.refElements[index] == nil {
					out.refElements[index] = map[string]value2.Value{}
				}
				out.refElements[index][suffix] = value
			}
		}
	}
	for name, value := range left.globals {
		if right.globals[name] == value {
			out.globals[name] = value
		}
	}
	return out
}

func sameDetailedValues(left, right summaryDetailedValues) bool {
	return sameNestedSummaryValues(left.refElements, right.refElements) &&
		sameStringSummaryValues(left.globals, right.globals)
}

func sameSummaryKnown(left, right map[int]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for index, known := range left {
		if right[index] != known {
			return false
		}
	}
	return true
}

func intersectSummaryValues(left, right map[int]value2.Value) map[int]value2.Value {
	out := make(map[int]value2.Value, min(len(left), len(right)))
	for index, value := range left {
		if other, ok := right[index]; ok && other == value {
			out[index] = value
		}
	}
	return out
}

func sameSummaryValues(left, right map[int]value2.Value) bool {
	if len(left) != len(right) {
		return false
	}
	for index, value := range left {
		if right[index] != value {
			return false
		}
	}
	return true
}
