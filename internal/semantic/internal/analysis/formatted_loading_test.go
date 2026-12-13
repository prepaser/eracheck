package analysis

import (
	"strings"
	"testing"
)

func TestFormattedLoaderExpressions(t *testing.T) {
	for _, tc := range []struct {
		source, code string
		line         int
		want         bool
	}{
		{"@F(ARGS=@\"{RAND(1)}\")\nRETURN\n", "ERA176", 1, true},
		{"@F(ARGS=@\"{USER_X}\")\nRETURN\n", "ERA176", 1, true},
		{"@F(ARGS=@\"{1/0}\")\nRETURN\n", "ERA176", 1, true},
		{"@F(ARGS=@\"{1}\")\nRETURN\n", "ERA176", 1, false},
		{"@F(ARGS=@\"{ABS(1)}\")\nRETURN\n", "ERA176", 1, false},
		{"@F(ARGS=@\"{USER_X/0}\")\nRETURN\n", "ERA176", 1, true},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": tc.source})
		if got := hasInitialValueCandidate(result, tc.code, tc.line); got != tc.want {
			t.Errorf("%q: got %v want %v: %#v", tc.source, got, tc.want, result.Candidates)
		}
		if strings.Contains(tc.source, "USER_X/0") {
			for _, c := range result.Candidates {
				if strings.Contains(c.Message, "division or remainder by zero") {
					t.Errorf("nonfoldable formatted operator reported a division fault: %#v", result.Candidates)
				}
			}
		}
	}
	for _, tc := range []struct {
		value string
		want  bool
	}{{`@"{1/0}"`, true}, {`@"{RAND(1)}"`, true}, {`@"{1}"`, false}, {`@"{ABS(1)}"`, false}} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIMS USER_A=" + tc.value + "\n"})
		if got := hasInitialValueCandidate(result, "ERA170", 1); got != tc.want {
			t.Errorf("%s: got %v want %v: %#v", tc.value, got, tc.want, result.Candidates)
		}
	}
}

func TestConstantArrayFoldingRespectsLegacyNameCulture(t *testing.T) {
	for _, tc := range []struct {
		engine, first, ref string
		fault              bool
	}{
		{"emuera-em", "3", "user_i", true},
		{"emuera-1824", "3", "user_i", false},
		{"common", "3", "user_i", false},
		{"emuera-1824", "4", "user_i", false},
		{"emuera-1824", "3", "USER_I", true},
	} {
		source := "\ufeff#DIM CONST USER_I,2=" + tc.first + ",4\n#DIM CONST USER_İ,2=4,4\n#DIM USER_A," + tc.ref + ":0-3\n"
		result := analyzeInitialValueFilesForEngine(t, map[string]string{"global.erh": source}, tc.engine)
		if got := hasInitialValueCandidate(result, "ERA151", 3); got != tc.fault {
			t.Errorf("%s/%s/%s: fault=%v want %v: %#v", tc.engine, tc.first, tc.ref, got, tc.fault, result.Candidates)
		}
	}
}

func TestOneElementConstantArrayKeepsElementZero(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM CONST USER_C,1=3\n#DIM USER_A,USER_C:0-3\n#DIM USER_B,USER_C-3\n"})
	if !hasInitialValueCandidate(result, "ERA151", 2) || !hasInitialValueCandidate(result, "ERA151", 3) {
		t.Fatalf("missing zero dimension: %#v", result.Candidates)
	}
}

func TestFormattedOperandTypes(t *testing.T) {
	for _, tc := range []struct {
		body    string
		invalid bool
	}{
		{`{"x"}`, true}, {`%1%`, true}, {`{1,"x"}`, true}, {`\@"x"?a#b\@`, true},
		{`{1}`, false}, {`%"x"%`, false}, {`{1,1}`, false}, {`\@0?a#b\@`, false},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\nPRINTFORM " + tc.body + "\nRETURN\n"})
		if got := hasInitialValueCandidate(result, "ERA159", 2); got != tc.invalid {
			t.Errorf("%s: got %v want %v: %#v", tc.body, got, tc.invalid, result.Candidates)
		}
	}
}
