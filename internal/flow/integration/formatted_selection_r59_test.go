package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedOperandStateOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, setup, statement string
			want                   bool
		}{
			{"decrement skipped", "USER_Q=1", `PRINTV STRLENS(@"{--USER_Q}"),USER_Q?STRLENS(@"{1/USER_Z}")#1`, false},
			{"decrement selected", "USER_Q=1", `PRINTV STRLENS(@"{--USER_Q}"),USER_Q?1#STRLENS(@"{1/USER_Z}")`, true},
			{"increment selected", "USER_Q=0", `PRINTV STRLENS(@"{++USER_Q}"),USER_Q?STRLENS(@"{1/USER_Z}")#1`, true},
			{"increment skipped", "USER_Q=0", `PRINTV STRLENS(@"{++USER_Q}"),USER_Q?1#STRLENS(@"{1/USER_Z}")`, false},
			{"unknown selection", "USER_Q=RAND:2", `PRINTV STRLENS(@"{--USER_Q}"),USER_Q?STRLENS(@"{1/USER_Z}")#1`, false},
			{"concatenated selection skipped", "USER_Q=1", `PRINTS @"{--USER_Q}"+(USER_Q?@"{1/USER_Z}"#@"ok")`, false},
			{"concatenated selection reached", "USER_Q=0", `PRINTS @"{++USER_Q}"+(USER_Q?@"{1/USER_Z}"#@"ok")`, true},
			{"strform increment safe", `USER_S '= "{++USER_Z}"`, `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, false},
			{"strform decrement safe", `USER_S '= "{--USER_Z}"`, `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, false},
			{"strform postfix safe", `USER_S '= "{USER_Z++}"`, `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, false},
			{"strform increment failure", "USER_S '= \"{++USER_Z}\"\nUSER_Z=-1", `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, true},
			{"strform decrement failure", "USER_S '= \"{--USER_Z}\"\nUSER_Z=1", `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, true},
			{"strform plain failure", `USER_S '= "plain"`, `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, true},
			{"strform first width failure", `USER_S '= "{1,-1}"`, `PRINTV STRLENS(STRFORM(@"%USER_S%")),STRLENS(@"{1/USER_Z}")`, false},
			{"strform argument fails before reinterpretation", "", `PRINTS STRFORM(@"{1/USER_Z}")`, true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_Q\n#DIM USER_Z\n#DIMS USER_S\nUSER_Z=0\n" + tc.setup + "\nSKIPDISP 0\n" + tc.statement + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				line := 8
				if tc.name == "strform increment failure" || tc.name == "strform decrement failure" {
					line++
				}
				if err != nil || hasDiagnostic(result, "ERA146", line) != tc.want {
					t.Fatalf("diagnostic = %v, want %v: %+v", err, tc.want, result.Diagnostics)
				}
				if tc.name == "strform first width failure" && !hasDiagnostic(result, "ERA156", line) {
					t.Fatalf("missing first width failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}
