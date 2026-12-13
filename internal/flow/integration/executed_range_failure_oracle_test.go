package integration

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecutedRangeFailureOrderConcreteOracle(t *testing.T) {
	var bounds [][3]int
	for start := -2; start <= 3; start++ {
		for end := -2; end <= 3; end++ {
			for _, step := range []int{-2, -1, 1, 2} {
				bounds = append(bounds, [3]int{start, end, step})
			}
		}
	}
	bounds = append(bounds, [3]int{math.MaxInt - 1, math.MaxInt, 1}, [3]int{math.MinInt + 1, math.MinInt, -1}, [3]int{0, math.MinInt, math.MinInt}, [3]int{0, math.MaxInt, math.MaxInt})
	bodies := []string{"PRINTV VALUES:USER_I", "PRINTV BAD:99, VALUES:USER_I", "PRINTV VALUES:USER_I, BAD:99", "PRINTV (USER_I >= 0 && USER_I < 3) && VALUES:USER_I", "PRINTV USER_I >= 0 && USER_I < 3 ? VALUES:USER_I # 0", "PRINTV USER_I < 0 ? VALUES:USER_I # 0"}
	var source strings.Builder
	want := map[int]bool{}
	line, id := 1, 0
	for _, bound := range bounds {
		for mode, body := range bodies {
			id++
			fmt.Fprintf(&source, "@ORDER_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\n#DIM BAD,1\nFOR USER_I,%d,%d,%d\n%s\nNEXT\n", id, bound[0], bound[1], bound[2], body)
			want[line+5] = concreteRangeHasInvalidAccess(bound[0], bound[1], bound[2], func(i int) (bool, bool, bool) {
				invalid := i < 0 || i >= 3
				switch mode {
				case 1:
					return false, false, true
				case 2:
					return true, invalid, true
				case 3, 4:
					return !invalid, false, false
				case 5:
					return i < 0, i < 0, false
				default:
					return true, invalid, false
				}
			})
			line += 7
		}
	}
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source.String()), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA138", "ERA146", "ERA164")
	seen := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" {
			seen++
			if !want[diagnostic.Line] {
				t.Fatalf("non-executed range failure: %+v", diagnostic)
			}
		}
	}
	if seen == 0 {
		t.Fatal("range oracle did not exercise any reported failure")
	}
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

func concreteRangeHasInvalidAccess(start, end, step int, access func(int) (evaluated, invalid, stop bool)) bool {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return false
	}
	for value := start; ; {
		evaluated, invalid, stop := access(value)
		if evaluated && invalid {
			return true
		}
		if stop {
			return false
		}
		if step > 0 && (value > math.MaxInt-step || value+step >= end) ||
			step < 0 && (value < math.MinInt-step || value+step <= end) {
			return false
		}
		value += step
	}
}
