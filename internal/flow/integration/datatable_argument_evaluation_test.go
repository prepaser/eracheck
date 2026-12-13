package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"strings"
	"testing"
)

func analyzeDataTableArgumentFixture(t *testing.T, body string) flowreport.Result {
	t.Helper()
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" + body + "\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestDataTableColumnMethodsEvaluateArgumentsAfterPresentTableGate(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "column existence",
			body: `DT_CREATE "table"
USER_N = DT_COLUMN_EXIST("table", TOSTR(1 / USER_ZERO))`,
			want: true,
		},
		{
			name: "column removal",
			body: `DT_CREATE "table"
USER_N = DT_COLUMN_REMOVE("table", TOSTR(1 / USER_ZERO))`,
			want: true,
		},
		{
			name: "fresh column type",
			body: `DT_RELEASE "table"
DT_CREATE "table"
USER_N = DT_COLUMN_ADD("table", "value", TOSTR(1 / USER_ZERO), 1)`,
			want: true,
		},
		{
			name: "fresh column nullable flag",
			body: `DT_RELEASE "table"
DT_CREATE "table"
USER_N = DT_COLUMN_ADD("table", "value", 1, ABS(1 / USER_ZERO))`,
			want: true,
		},
	}
	for _, test := range tests {
		for _, command := range []bool{false, true} {
			t.Run(test.name, func(t *testing.T) {
				body := test.body
				if command {
					start := strings.LastIndex(body, "USER_N = ")
					call := body[start+len("USER_N = "):]
					name, args, _ := strings.Cut(call, "(")
					body = body[:start] + name + " " + strings.TrimSuffix(args, ")")
				}
				result := analyzeDataTableArgumentFixture(t, body)
				line := 6
				if test.name == "fresh column type" || test.name == "fresh column nullable flag" {
					line = 7
				}
				if got := hasDiagnostic(result, "ERA146", line); got != test.want {
					t.Fatalf("ERA146 = %v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableColumnMethodsSkipArgumentsBeforePresentTable(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "column existence",
			body: `USER_N = DT_COLUMN_EXIST("missing", TOSTR(1 / USER_ZERO))`,
		},
		{
			name: "column removal",
			body: `USER_N = DT_COLUMN_REMOVE("missing", TOSTR(1 / USER_ZERO))`,
		},
		{
			name: "column add",
			body: `USER_N = DT_COLUMN_ADD("missing", "value", TOSTR(1 / USER_ZERO), 1)`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeDataTableArgumentFixture(t, test.body)
			if hasAnyDiagnostic(result, "ERA146") {
				t.Fatalf("missing-table argument was evaluated: %+v", result.Diagnostics)
			}
		})
	}
}

func TestDataTableColumnAddSkipsFreshColumnArgumentsWhenColumnExists(t *testing.T) {
	result := analyzeDataTableArgumentFixture(t, `DT_RELEASE "table"
DT_CREATE "table"
USER_N = DT_COLUMN_ADD("table", "id", ABS(1 / USER_ZERO), ABS(1 / USER_ZERO))
USER_N = 1 / USER_ZERO`)
	if !hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("existing id column did not stop later arguments: %+v", result.Diagnostics)
	}
	if hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("existing id column evaluated a skipped type/nullable argument: %+v", result.Diagnostics)
	}
}

func TestDataTableColumnProofUsesPhysicalStatementOccurrence(t *testing.T) {
	body := `DT_RELEASE "table"
DT_CREATE "table"
USER_ZERO = 1
USER_N = DT_COLUMN_ADD("table", "value", 1 / USER_ZERO, 1)
USER_ZERO = 0
USER_N = DT_COLUMN_ADD("table", "value", 1 / USER_ZERO, 1)`
	result := analyzeDataTableArgumentFixture(t, body)
	assertNoUnexpectedErrors(t, result)
	if hasAnyDiagnostic(result, "ERA146") {
		t.Fatalf("second identical source occurrence borrowed fresh-column proof: %+v", result.Diagnostics)
	}
	control := analyzeDataTableArgumentFixture(t, strings.Replace(body, "USER_ZERO = 1", "USER_ZERO = 0", 1))
	assertNoUnexpectedErrors(t, control, "ERA146")
	if !hasDiagnostic(control, "ERA146", 8) {
		t.Fatalf("fresh column did not evaluate its type: %+v", control.Diagnostics)
	}
}
