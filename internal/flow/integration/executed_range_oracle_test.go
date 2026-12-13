package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecutedRangeConcreteOracle(t *testing.T) {
	guards := []struct {
		source string
		eval   func(int) bool
	}{
		{"USER_I < 0", func(i int) bool { return i < 0 }},
		{"USER_I >= 0 && USER_I < 3", func(i int) bool { return i >= 0 && i < 3 }},
		{"USER_I == -1 || USER_I == 3", func(i int) bool { return i == -1 || i == 3 }},
		{"!(USER_I != 3)", func(i int) bool { return i == 3 }},
	}
	var source strings.Builder
	want := map[int]bool{}
	line, id := 1, 0
	for _, bounds := range [][3]int{{-2, 5, 1}, {4, -3, -1}, {-2, 5, 2}, {4, -3, -2}, {0, 0, 1}, {0, 3, 1}} {
		for _, guard := range guards {
			for _, inverse := range []bool{false, true} {
				for _, offset := range []int{-1, 0, 1} {
					id++
					fmt.Fprintf(&source, "@EXECUTED_%d\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\nFOR USER_I, %d, %d, %d\n", id, bounds[0], bounds[1], bounds[2])
					line += 4
					access := fmt.Sprintf("NAMES:(USER_I %+d)", offset)
					left, right := access, `""`
					if inverse {
						left, right = right, left
					}
					fmt.Fprintf(&source, "PRINTS (%s) ? %s # %s\nNEXT\n", guard.source, left, right)
					bad := false
					for _, i := range concreteForValues(bounds[0], bounds[1], bounds[2]) {
						if guard.eval(i) != inverse && (i+offset < 0 || i+offset >= 3) {
							bad = true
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

func TestExecutedShortCircuitRangeConcreteOracle(t *testing.T) {
	var source strings.Builder
	want := map[int]bool{}
	line, id := 1, 0
	for _, bounds := range [][3]int{{-2, 5, 1}, {4, -3, -1}, {-2, 5, 2}, {4, -3, -2}} {
		for _, op := range []string{"&&", "||", "!&", "!|"} {
			for _, limit := range []int{-1, 0, 3, 4} {
				id++
				fmt.Fprintf(&source, "@SHORT_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES, 3\nFOR USER_I, %d, %d, %d\n", id, bounds[0], bounds[1], bounds[2])
				line += 4
				fmt.Fprintf(&source, "VALUES:0 = (USER_I < %d) %s VALUES:USER_I\nNEXT\n", limit, op)
				bad := false
				for _, i := range concreteForValues(bounds[0], bounds[1], bounds[2]) {
					read := i < limit
					if op == "||" || op == "!|" {
						read = !read
					}
					if read && (i < 0 || i >= 3) {
						bad = true
					}
				}
				want[line] = bad
				line += 2
			}
		}
	}
	assertExecutedRangeOracle(t, source.String(), want)
}

func TestExecutedRangeSeparatesSiblingAccesses(t *testing.T) {
	source := "@MAIN\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\nFOR USER_I, -1, 4\nPRINTS USER_I >= 0 && USER_I < 3 ? NAMES:USER_I # NAMES:USER_I\nNEXT\n"
	assertExecutedRangeOracle(t, source, map[int]bool{5: true})
}

func TestExecutedRangeUnknownGuardsStaySilent(t *testing.T) {
	for _, guard := range []string{"ARG == 0", "UNKNOWN() == 0", "VALUES:0 == 0"} {
		source := "@MAIN(ARG)\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\n#DIM VALUES, 1\nVALUES:0 = RAND:2\nFOR USER_I, -1, 4\nPRINTS " + guard + " ? NAMES:USER_I # \"\"\nNEXT\nRETURN\n@UNKNOWN\n#FUNCTION\nRETURNF RAND:2\n"
		assertExecutedRangeOracle(t, source, map[int]bool{7: false})
	}
}

func TestExecutedRangeLargeProgressionWithoutEnumeration(t *testing.T) {
	for _, step := range []int{1, 2} {
		source := fmt.Sprintf("@MAIN\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\nFOR USER_I, 0, 1000000000000, %d\nPRINTS USER_I == 999999999999 ? NAMES:USER_I # \"\"\nNEXT\n", step)
		assertExecutedRangeOracle(t, source, map[int]bool{5: step == 1})
	}
}

func TestExecutedRangeShortCircuitLeftAlwaysEvaluates(t *testing.T) {
	source := "@MAIN(ARG)\n#DIM DYNAMIC USER_I\n#DIM VALUES, 3\nFOR USER_I, -1, 3\nVALUES:0 = VALUES:USER_I && ARG\nNEXT\n"
	assertExecutedRangeOracle(t, source, map[int]bool{5: true})
}

func TestExecutedRangeRejectsCounterWraparound(t *testing.T) {
	source := "@MAIN\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\nFOR USER_I, 9223372036854775806, 9223372036854775807, 2\nPRINTS USER_I > 0 ? NAMES:USER_I # \"\"\nNEXT\n"
	assertExecutedRangeOracle(t, source, map[int]bool{5: false})
}

func TestExecutedRangeRejectsUncertifiedLabelEntry(t *testing.T) {
	for _, statement := range []string{`PRINTS USER_I < 0 ? NAMES:USER_I # ""`, `PRINTS NAMES:USER_I`} {
		source := "@MAIN\n#DIM DYNAMIC USER_I\n#DIMS NAMES, 3\nUSER_I = 0\nGOTO BODY\nFOR USER_I, -1, 3\n$BODY\n" + statement + "\nNEXT\n"
		assertExecutedRangeOracle(t, source, map[int]bool{8: false})
	}
}

func assertExecutedRangeOracle(t *testing.T, source string, want map[int]bool) {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA138", "ERA146", "ERA164")
	got := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" {
			if got[diagnostic.Line] {
				t.Fatalf("duplicate ERA164 at line %d", diagnostic.Line)
			}
			got[diagnostic.Line] = true
		}
	}
	for at, bad := range want {
		if got[at] != bad {
			t.Errorf("line %d: ERA164=%t, concrete invalid executed access=%t", at, got[at], bad)
		}
		delete(got, at)
	}
	if len(got) != 0 {
		t.Fatalf("unexpected ERA164: %v", got)
	}
}
