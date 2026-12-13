package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableOptionsReadColumnBeforeTable(t *testing.T) {
	for _, reduction := range []string{"NO", "YES"} {
		for _, test := range []struct {
			name, statement, first string
		}{
			{"column divide", `DT_COLUMN_OPTIONS 1,TOSTR(1/USER_Z),DEFAULT,1`, "ERA146"},
			{"column wrong type", `DT_COLUMN_OPTIONS TOSTR(1/USER_Z),1/USER_Z,DEFAULT,1`, "ERA178"},
			{"table divide", `DT_COLUMN_OPTIONS TOSTR(1/USER_Z),TOSTR(1/(USER_Z+1)),DEFAULT,1`, "ERA146"},
			{"missing table", `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/USER_Z`, "ERA178"},
			{"rejected option", `DT_COLUMN_OPTIONS "d","id",BAD,1`, "ERA156"},
		} {
			t.Run(reduction+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nDT_RELEASE \"d\"\n" + test.statement + "\nPRINTV 1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, test.first, 6) || hasDiagnostic(result, "ERA146", 7) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableOptionsNumericLiteralNames(t *testing.T) {
	for _, reduction := range []string{"NO", "YES"} {
		for _, test := range []struct {
			name, setup, statement, first string
			tail                          bool
		}{
			{"literal table", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1,"id",DEFAULT,1`, "", true},
			{"positive literal table", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS +1,"id",DEFAULT,1`, "", true},
			{"literal table missing", "DT_RELEASE \"\"", `DT_COLUMN_OPTIONS 1,"id",DEFAULT,1`, "ERA178", false},
			{"literal column missing", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS "",1,DEFAULT,1`, "ERA178", false},
			{"literal table wrong default", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1,"id",DEFAULT,"bad"`, "ERA178", false},
			{"literal table reached default", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1,"id",DEFAULT,1/USER_Z`, "ERA146", false},
			{"string table control", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS "","id",DEFAULT,1`, "", true},
			{"folded table", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1+2,"id",DEFAULT,1`, "FOLD", true},
			{"folded method table", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS ABS(-1),"id",DEFAULT,1`, "FOLD", true},
			{"tracked method table", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS ABS(USER_Z),"id",DEFAULT,1`, "ERA178", false},
			{"folded table reached default", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1+2,"id",DEFAULT,1/USER_Z`, "FOLD_DEFAULT", false},
			{"constant division during construction", "DT_RELEASE \"\"\nDT_CREATE \"\"", `DT_COLUMN_OPTIONS 1/0,"id",DEFAULT,1`, "FOLD_DIVIDE", false},
		} {
			t.Run(reduction+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				prefix := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + test.setup + "\n"
				line := strings.Count(prefix, "\n") + 1
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(prefix+test.statement+"\nPRINTV 1/USER_Z\nRETURN\n"), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				first, tail := test.first, test.tail
				switch first {
				case "FOLD":
					first = ""
					if reduction == "NO" {
						first, tail = "ERA178", false
					}
				case "FOLD_DEFAULT":
					first = "ERA146"
					if reduction == "NO" {
						first = "ERA178"
					}
				case "FOLD_DIVIDE":
					first = "ERA146"
					if reduction == "NO" {
						first = "ERA178"
					}
				}
				if err != nil || first != "" && !hasDiagnostic(result, first, line) || hasDiagnostic(result, "ERA146", line+1) != tail {
					t.Fatalf("diagnostics: %+v, error: %v", result.Diagnostics, err)
				}
				if first == "" && hasDiagnostic(result, "ERA178", line) {
					t.Fatalf("unexpected failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableColumnAddFailureStopsContinuation(t *testing.T) {
	for _, test := range []struct {
		name, setup, call, want string
		tail                    bool
	}{
		{"bad type", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `DT_COLUMN_ADD "d","value","int"`, "ERA178", false},
		{"valid type", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `DT_COLUMN_ADD "d","value","int32"`, "", true},
		{"column division", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `DT_COLUMN_ADD "d",TOSTR(1/USER_Z),"int32"`, "ERA146", false},
		{"missing table", "DT_RELEASE \"d\"\n", `DT_COLUMN_ADD "d",TOSTR(1/USER_Z),"int32"`, "", true},
		{"existing column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n", `DT_COLUMN_ADD "d","id",1/USER_Z`, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + test.setup
			source := prefix + test.call + "\nPRINTV 1/USER_Z\nRETURN\n"
			line := strings.Count(prefix, "\n") + 1
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if test.want != "" && !hasDiagnostic(result, test.want, line) || hasDiagnostic(result, "ERA146", line+1) != test.tail {
				t.Fatalf("diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}

func TestDataTableColumnAddFailureStopsLaterChecks(t *testing.T) {
	const source = `@MAIN
#DIMS USER_T
USER_T '= "d"
DT_RELEASE USER_T
DT_CREATE USER_T
DT_COLUMN_ADD "d","value","int"
DT_RELEASE USER_T
DT_CREATE USER_T
DT_COLUMN_ADD "d","value","int"
RETURN
`
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if !hasDiagnostic(result, "ERA178", 6) || hasDiagnostic(result, "ERA178", 9) {
		t.Fatalf("diagnostics: %+v", result.Diagnostics)
	}
}
