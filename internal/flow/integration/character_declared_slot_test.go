package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDeclaredCharacterAssignmentSlot(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name        string
			chars       int
			target, ref string
			fault       bool
		}{
			{"implicit empty", 0, "0", "USER_C:0", true},
			{"explicit empty", 0, "0", "USER_C:0:0", true},
			{"implicit valid", 1, "0", "USER_C:0", false},
			{"explicit valid", 1, "0", "USER_C:0:0", false},
			{"implicit invalid", 1, "1", "USER_C:0", true},
			{"explicit invalid", 1, "0", "USER_C:1:0", true},
			{"explicit negative", 1, "0", "USER_C:(-1):0", true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_C,3\n"), 0600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nDELALLCHARA\n"
				for range tc.chars {
					source += "ADDVOIDCHARA\n"
				}
				source += fmt.Sprintf("TARGET=%s\n%s=7\nPRINTV 1/USER_Z\nRETURN\n", tc.target, tc.ref)
				mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				line := 6 + tc.chars
				if hasDiagnostic(result, "ERA156", line) != tc.fault || (tc.fault && hasDiagnostic(result, "ERA146", line+1) || !tc.fault && !hasDiagnostic(result, "ERA146", line+1)) {
					t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCharacterWriteDoesNotPreserveMutatedScalar(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_C,3\n"), 0600)
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nDELALLCHARA\nADDVOIDCHARA\nUSER_C:0:0=++USER_Z\nPRINTV 1/USER_Z\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("mutated scalar retained its old value: %+v", result.Diagnostics)
	}
}

func TestStringCharacterWritePreservesScalar(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, assignment := range []string{`USER_C:0:0 '= "OK"`, `USER_C:0:0 = OK`} {
			t.Run(engine+"/"+assignment, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIMS CHARADATA USER_C,3\n"), 0600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\n" + assignment + "\nPRINTV 1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("missing division: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestStringCharacterWriteDoesNotPreserveMutation(t *testing.T) {
	for _, assignment := range []string{`USER_C:0:0 '= TOSTR(++USER_Z)`, `USER_C:0:0 = %TOSTR(++USER_Z)%`} {
		t.Run(assignment, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIMS CHARADATA USER_C,3\n"), 0600)
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nDELALLCHARA\nADDVOIDCHARA\n" + assignment + "\nPRINTV 1/USER_Z\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 7) {
				t.Fatalf("mutated value retained: %+v", result.Diagnostics)
			}
		})
	}
}
