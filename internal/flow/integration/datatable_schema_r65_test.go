package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableDefaultPreservesSchemaForFollowingFailure(t *testing.T) {
	for _, reduction := range []string{"NO", "YES"} {
		for _, test := range []struct {
			name, previous, next, code string
		}{
			{"same table type", `DT_COLUMN_OPTIONS "d","id",DEFAULT,3`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "ERA178"},
			{"other table type", `DT_COLUMN_OPTIONS "other","id",DEFAULT,3`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "ERA178"},
			{"same table division", `DT_COLUMN_OPTIONS "d","id",DEFAULT,3`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/USER_Z`, "ERA146"},
			{"mutating default", `DT_COLUMN_OPTIONS "d","id",DEFAULT,++USER_N`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "ERA178"},
		} {
			t.Run(reduction+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_N\nSKIPDISP 0\nUSER_Z=0\nUSER_N=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_RELEASE \"other\"\nDT_CREATE \"other\"\n" + test.previous + "\n"
				line := strings.Count(prefix, "\n") + 1
				source := prefix + test.next + "\nPRINTV 1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, test.code, line) || hasDiagnostic(result, "ERA146", line+1) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableDefaultArrayAfterMutation(t *testing.T) {
	for _, test := range []struct {
		name, initial, code string
		line                int
	}{
		{"out of range", "5", "ERA138", 9},
		{"in range", "4", "ERA146", 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_N\n#DIM USER_A,4\n#DIM USER_Z\nSKIPDISP 0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nUSER_N=" + test.initial + "\nDT_COLUMN_OPTIONS \"d\",\"id\",DEFAULT,--USER_N,DEFAULT,USER_A:USER_N\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, test.code, test.line) {
				t.Fatalf("missing %s at line %d: %+v", test.code, test.line, result.Diagnostics)
			}
			if test.name == "out of range" && hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("reported unreachable divisor: %+v", result.Diagnostics)
			}
		})
	}
}
