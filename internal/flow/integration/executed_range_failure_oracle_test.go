package integration

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
)

func TestExecutedRangeFailureOrderConcreteOracle(t *testing.T) {
	// The positive magnitude of MinInt overflows before unary minus is applied.
	literal := func(x int) string {
		if x == math.MinInt {
			return fmt.Sprintf("(%d - 1)", math.MinInt+1)
		}
		return fmt.Sprint(x)
	}
	bounds := [][3]int{
		{-2, 3, 1}, {-1, 2, 2}, {0, 3, 1}, {0, 0, 1}, {3, 0, 1},
		{3, -2, -1}, {3, 0, -2}, {2, -2, -1}, {0, 3, -1}, {0, 0, -1},
		{2, -1, -2}, {-2, 2, 2},
		{math.MaxInt - 1, math.MaxInt, 1}, {math.MinInt + 1, math.MinInt, -1},
		{0, math.MinInt, math.MinInt}, {0, math.MaxInt, math.MaxInt},
	}
	var source strings.Builder
	want := map[int]bool{}
	line := 1
	for _, bound := range bounds {
		start, end, step := bound[0], bound[1], bound[2]
		values := concreteForValues(start, end, step)
		outside, _ := concreteIndexBounds(values, 0, 3)
		firstOutside := len(values) > 0 && (values[0] < 0 || values[0] >= 3)
		negative := slices.ContainsFunc(values, func(i int) bool { return i < 0 })
		for _, tc := range []struct {
			operands string
			invalid  bool
		}{
			{"VALUES:USER_I", outside},
			{"BAD:99, VALUES:USER_I", false},
			{"VALUES:USER_I, BAD:99", firstOutside},
			{"(USER_I >= 0 && USER_I < 3) && VALUES:USER_I", false},
			{"USER_I >= 0 && USER_I < 3 ? VALUES:USER_I # 0", false},
			{"USER_I < 0 ? VALUES:USER_I # 0", negative},
		} {
			fmt.Fprintf(&source, "@ORDER_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\n#DIM BAD,1\nFOR USER_I,%s,%s,%s\nPRINTV %s\nNEXT\n", line, literal(start), literal(end), literal(step), tc.operands)
			want[line+5] = tc.invalid
			line += 7
		}
	}
	fmt.Fprintf(&source, "@LIMIT\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\nFOR USER_I,-1,%d,1\nPRINTV VALUES:USER_I\nNEXT\n", math.MinInt)
	want[line+4] = false
	assertExecutedRangeOracle(t, source.String(), want)
}

func TestExecutedRangeFailureStopsConcreteIterations(t *testing.T) {
	var source strings.Builder
	want := map[int]bool{}
	line, id := 1, 0
	for _, start := range []int{-1, 0, 2} {
		for _, end := range []int{2, 4} {
			for _, prefix := range []bool{false, true} {
				for _, fault := range []bool{false, true} {
					id++
					fmt.Fprintf(&source, "@FAULT_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\n#DIM OTHER,1\n#DIM VALUE\nFOR USER_I,%d,%d\n", id, start, end)
					line += 6
					other := "1"
					if fault {
						other = "OTHER:99"
					}
					left, right := "VALUES:USER_I", other
					if prefix {
						left, right = right, left
					}
					fmt.Fprintf(&source, "VALUE = %s + %s\nNEXT\n", left, right)
					bad := false
					for i := start; i < end; i++ {
						if prefix && fault {
							break
						}
						if i < 0 || i >= 3 {
							bad = true
							break
						}
						if fault {
							break
						}
					}
					want[line] = bad
					line += 2
				}
			}
		}
	}
	assertExecutedRangeOracle(t, source.String(), want)
}
