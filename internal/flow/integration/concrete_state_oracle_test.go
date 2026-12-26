package integration

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
)

func TestConcreteForArrayOracle(t *testing.T) {
	source, want, mixed := concreteForArrayCases()
	if !mixed {
		t.Fatal("oracle did not include a mixed in-bounds/out-of-bounds iteration")
	}
	assertExecutedRangeOracle(t, source, want)
}

func concreteForArrayCases() (string, map[int]bool, bool) {
	var source strings.Builder
	want := map[int]bool{}
	line := 1
	mixed := false
	for size := 1; size <= 4; size++ {
		fmt.Fprintf(&source, "@FOR_ARRAY_%d\n#DIM VALUES, %d\n", size, size)
		line += 2
		mixed = appendForArrayCases(&source, want, &line, size) || mixed
	}
	return source.String(), want, mixed
}

func appendForArrayCases(source *strings.Builder, want map[int]bool, line *int, size int) bool {
	mixed := false
	for start := -3; start <= 4; start++ {
		for end := -3; end <= 4; end++ {
			mixed = appendForStepCases(source, want, line, size, start, end) || mixed
		}
	}
	return mixed
}

func appendForStepCases(source *strings.Builder, want map[int]bool, line *int, size, start, end int) bool {
	mixed := false
	for _, step := range []int{-3, -2, -1, 1, 2, 3} {
		values := concreteForValues(start, end, step)
		// Keep equal and reversed bounds for each step without enumerating every empty loop.
		if len(values) == 0 && (start != 0 || end < -1 || end > 1) {
			continue
		}
		for _, offset := range []int{-1, 0, 1} {
			hasOOB, hasInBounds := concreteIndexBounds(values, offset, size)
			mixed = mixed || hasOOB && hasInBounds
			fmt.Fprintf(source, "FOR I, %d, %d, %d\n", start, end, step)
			*line++
			fmt.Fprintf(source, "VALUES:(I %+d) = 0\nNEXT\n", offset)
			want[*line] = hasOOB
			*line += 2
		}
	}
	return mixed
}

func concreteIndexBounds(values []int, offset, size int) (bool, bool) {
	hasOOB, hasInBounds := false, false
	for _, value := range values {
		index := value + offset
		hasOOB = hasOOB || index < 0 || index >= size
		hasInBounds = hasInBounds || index >= 0 && index < size
	}
	return hasOOB, hasInBounds
}

func concreteForValues(start, end, step int) []int {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return nil
	}
	values := []int{}
	for value := start; ; {
		values = append(values, value)
		if step > 0 && (value > math.MaxInt-step || value+step >= end) ||
			step < 0 && (value < math.MinInt-step || value+step <= end) {
			return values
		}
		value += step
	}
}

func TestConcreteRuntimeStateOracle(t *testing.T) {
	tests := []struct {
		name      string
		global    string
		character string
		source    string
		dead      []int
		live      []int
	}{
		{name: "certified ref post-state", source: "@ZERO(USER_ARG)\n#DIM REF USER_ARG\nUSER_ARG = 0\n@MAIN\n#DIM USER_X\nUSER_X = 1\nCALL ZERO(USER_X)\nIF USER_X != 0\nENDIF\n", dead: []int{8}},
		{name: "unknown REF actual", source: "@ZERO(USER_ARG)\n#DIM REF USER_ARG\nUSER_ARG = 0\n@MAIN\n#DIM USER_X\nUSER_X = 1\nCALLFORM MISSING_{TARGET}(USER_X)\nIF USER_X != 0\nENDIF\n", live: []int{8}},
		{name: "certified global post-state", global: "#DIM GLOBAL USER_G\n", source: "@RESET\nUSER_G = 0\n@MAIN\nUSER_G = 1\nCALL RESET\nIF USER_G != 0\nENDIF\n", dead: []int{6}},
		{name: "partial REF write", source: "@MAYBE(USER_ARG)\n#DIM REF USER_ARG\nSIF FLAG:0\nUSER_ARG = 0\n@MAIN\n#DIM USER_X\nUSER_X = 1\nCALL MAYBE(USER_X)\nIF USER_X != 0\nENDIF\n", live: []int{9}},
		{name: "unsupported character transition", source: "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nIF CHARANUM != 1\nENDIF\n", dead: []int{4}},
		{name: "unknown character addition", source: "@MAIN\nDELALLCHARA\nADDCHARA FLAG:0\nIF CHARANUM == 1\nENDIF\n", live: []int{4}},
		{name: "rejected character addition", character: "NO,1\nCFLAG,0,0\n", source: "@MAIN\nDELALLCHARA\nADDCHARA 2\nIF CHARANUM == 1\nENDIF\n", live: []int{4}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runConcreteRuntimeStateOracle(t, test.global, test.character, test.source, test.dead, test.live)
		})
	}
}

func runConcreteRuntimeStateOracle(t *testing.T, global, character, source string, wantDead, wantLive []int) {
	t.Helper()
	dir := t.TempDir()
	if global != "" {
		mustWriteFile(t, filepath.Join(dir, testGlobalFile), []byte(global), 0o644)
	}
	if character != "" {
		mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
		mustWriteFile(t, filepath.Join(dir, "CSV", "Chara.csv"), []byte(character), 0o644)
	}
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA156")
	dead := era200Lines(result)
	for _, line := range wantDead {
		if !dead[line] {
			t.Fatalf("missing certified dead branch at %d: %#v", line, result.Diagnostics)
		}
	}
	for _, line := range wantLive {
		if dead[line] {
			t.Fatalf("uncertain state produced dead branch at %d: %#v", line, result.Diagnostics)
		}
	}
}

func TestConcreteForSelectExits(t *testing.T) {
	cases := []struct {
		selection string
		bad       bool
	}{
		{"CASE IS < 0\nBREAK", true},
		{"CASE IS<0\nBREAK", true},
		{"CASE IS >= 2\nBREAK", false},
		{"CASE 0 TO 2\nPRINTL hit\nCASE 2\nBREAK", true},
		{"CASE 0, 1\nCONTINUE\nCASEELSE\nBREAK", false},
		{"CASE 0 TO 1\nPRINTL hit\nCASEELSE\nRETURN", false},
		{"CASE IS < 0\nSELECTCASE USER_I\nCASE 0\nBREAK\nENDSELECT", true},
	}
	var source strings.Builder
	want := make(map[int]bool)
	line := 1
	for i, tc := range cases {
		fmt.Fprintf(&source, "@SELECT_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES,2\nFOR USER_I,0,3\nSELECTCASE USER_I\n%s\nENDSELECT\nPRINTV VALUES:USER_I\nNEXT\nRETURN\n", i, tc.selection)
		want[line+strings.Count(tc.selection, "\n")+7] = tc.bad
		line += strings.Count(tc.selection, "\n") + 10
	}
	assertExecutedRangeOracle(t, source.String(), want)
}
