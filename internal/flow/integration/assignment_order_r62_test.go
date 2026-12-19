package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentArrayAndCompoundOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, declarations, setup, statement, first string
			tail                                        bool
		}{
			{"string selector", "#DIMS USER_M,2,3", "", `USER_M:0:(1/USER_Z) '= "ok"`, "ERA146", false},
			{"raw string selector", "#DIMS USER_M,2", "", "USER_M:(1/USER_Z) = hello", "ERA146", false},
			{"string literal bounds", "#DIMS USER_M,2,3", "", `USER_M:0:3 '= TOSTR(1/USER_Z)`, "ERA138", false},
			{"numeric wrong type", "#DIM USER_M,4", "", `USER_M:0=TOSTR(1/USER_Z)`, "ERA148", false},
			{"string wrong type", "#DIMS USER_M,4", "", `USER_M:0 '= 1/USER_Z`, "ERA148", false},
			{"string batch overflow", "#DIMS USER_M,4", "", `USER_M:2 '= "a","b","c"`, "ERA138", false},
			{"string batch fits", "#DIMS USER_M,4", "", `USER_M:1 '= "a","b","c"`, "", true},
			{"scalar compound rhs", "#DIM USER_M", "", "USER_M+=1/USER_Z", "ERA146", false},
			{"scalar quotient", "#DIM USER_M", "", "USER_M/=USER_Z", "ERA146", false},
			{"scalar remainder", "#DIM USER_M", "", "USER_M%=USER_Z", "ERA146", false},
			{"array quotient", "#DIM USER_M,4", "", "USER_M:0/=USER_Z", "ERA146", false},
			{"array remainder", "#DIM USER_M,4", "", "USER_M:0%=USER_Z", "ERA146", false},
			{"array literal divisor", "#DIM USER_M,4", "", "USER_M:0/=0", "ERA146", false},
			{"array invalid before divisor", "#DIM USER_M,4", "", "USER_M:4/=USER_Z", "ERA138", false},
			{"constant target before divisor", "#DIM CONST USER_M=1", "", "USER_M/=USER_Z", "ERA134", false},
			{"safe quotient", "#DIM USER_M", "USER_Z=1\n", "USER_M/=USER_Z", "", true},
			{"tracked destination", "#DIM USER_M,2,3", "USER_I=2\n", "USER_M:USER_I:0=0", "ERA138", false},
			{"tracked increment target", "#DIM USER_M,4", "USER_I=4\n", "USER_M:USER_I++", "ERA138", false},
			{"rhs before destination", "#DIM USER_M,2,3", "USER_I=2\n", "USER_M:USER_I:0=1/USER_Z", "ERA146", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_L\n" + tc.declarations + "\nUSER_Z=0\nSKIPDISP 0\n" + tc.setup
				firstLine := 8
				if tc.setup != "" {
					firstLine++
				}
				source := prefix + tc.statement + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || tc.first != "" && !hasDiagnostic(result, tc.first, firstLine) || hasDiagnostic(result, "ERA146", firstLine+2) != tc.tail {
					t.Fatalf("assignment: %v, %+v", err, result.Diagnostics)
				}
				for _, code := range []string{"ERA138", "ERA146", "ERA148"} {
					if code != tc.first && hasDiagnostic(result, code, firstLine) {
						t.Fatalf("unexpected %s: %+v", code, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestImplicitCharacterAssignmentSelector(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_CA,4\n"), 0o600)
		source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=0\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nSKIPDISP 0\nUSER_CA:(1/USER_Z)=0\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
		if err != nil || !hasDiagnostic(result, "ERA146", 9) || hasDiagnostic(result, "ERA146", 11) {
			t.Fatalf("%s: %v, %+v", engine, err, result.Diagnostics)
		}
	}
}

func TestAssignmentIndexIncrementSurvivesWrite(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, setup, statement string
			reached                bool
		}{
			{"selector decrements", "USER_I=1", "USER_A:(--USER_I)=1", true},
			{"selector increments", "USER_I=0", "USER_A:(++USER_I)=1", false},
			{"batch decrements index", "USER_I=1", "USER_A:USER_I=--USER_I,2", true},
			{"batch increments index", "USER_I=0", "USER_A:USER_I=++USER_I,2", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_I\n#DIM USER_A,4\n" + tc.setup + "\nSKIPDISP 0\n" + tc.statement + "\nPRINTV 1/USER_I\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if hasDiagnostic(result, "ERA146", 7) != tc.reached {
					t.Fatalf("%+v", result.Diagnostics)
				}
			})
		}
	}
}
