package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentFailureOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, setup, statement, code string
			tail                         bool
		}{
			{"rank two selector", "", "USER_M:0:(1/USER_Z)=0", "ERA146", false},
			{"rank two bounds", "", "USER_M:0:3=1/USER_Z", "ERA138", false},
			{"const target", "", "USER_K=1/USER_Z", "ERA134", false},
			{"wrong type", "", "USER_Z=TOSTR(1/USER_Z)", "ERA148", false},
			{"compound selector", "", "USER_A:(1/USER_Z)+=1", "ERA146", false},
			{"compound bounds", "", "USER_A:4+=1/USER_Z", "ERA138", false},
			{"compound rhs", "", "USER_A:0+=1/USER_Z", "ERA146", false},
			{"compound selector mutation", "", "USER_A:(--USER_T)+=1/USER_T", "ERA146", false},
			{"increment selector", "", "USER_A:(1/USER_Z)++", "ERA146", false},
			{"batch rhs", "", "USER_A:0=1,1/USER_Z", "ERA146", false},
			{"batch rhs before tracked target", "USER_T=4\n", "USER_A:USER_T=1,1/USER_Z", "ERA146", false},
			{"batch mutation", "", "USER_A:0=--USER_T,1/USER_T", "ERA146", false},
			{"batch target", "", "USER_A:(1/USER_Z)=1,2", "ERA146", false},
			{"batch overflow", "", "USER_A:2=1,2,3", "ERA138", false},
			{"batch tracked overflow", "USER_T=2\n", "USER_A:USER_T=1,2,3", "ERA138", false},
			{"batch fits", "", "USER_A:1=1,2,3", "", true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_T\n#DIM USER_L\n#DIM USER_A,4\n#DIM USER_M,2,3\n#DIM CONST USER_K=0\nUSER_Z=0\nUSER_T=1\nSKIPDISP 0\n" + tc.setup
				line := 11
				if tc.setup != "" {
					line++
				}
				source := prefix + tc.statement + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || tc.code != "" && !hasDiagnostic(result, tc.code, line) || hasDiagnostic(result, "ERA146", line+2) != tc.tail {
					t.Fatalf("assignment: %v, %+v", err, result.Diagnostics)
				}
				if tc.code != "ERA146" && hasDiagnostic(result, "ERA146", line) {
					t.Fatalf("unexpected divisor: %+v", result.Diagnostics)
				}
				if tc.code != "ERA138" && hasDiagnostic(result, "ERA138", line) {
					t.Fatalf("unexpected bounds: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCachedGetnumAssignmentSelector(t *testing.T) {
	for _, argument := range []string{
		`GETNUM(USER_A,"key")`,
		`GETNUM(USER_A,"key",USER_T)`,
		`GETNUM(USER_A,"key",1+(++USER_T))`,
		`GETNUM(USER_A,"key",1+USER_T++)`,
		`GETNUM(USER_A,"ke"+"y",++USER_T)`,
	} {
		t.Run(argument, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_A,4\n#DIM USER_Z\n#DIM USER_T\n#DIM USER_L\nUSER_Z=0\nSKIPDISP 0\nUSER_A:(1/USER_Z)=" + argument + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\xef\xbb\xbfReduce argument on load:YES\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 10) {
				t.Fatalf("cached GETNUM: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}
