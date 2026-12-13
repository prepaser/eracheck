package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNestedCallPreservesCallerPrivateScalar(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, helper string
			want         bool
		}{
			{"independent global", "USER_G=1", true},
			{"qualified local", "USER_Z@MAIN=1\nUSER_G=1", false},
			{"unresolved call", "CALL USER_UNKNOWN\nUSER_G=1", false},
			{"reentrant call", "CALL MAIN\nUSER_G=1", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nCALL USER_F\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nCALL USER_H\nRETURN\n@USER_H\n" + test.helper + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want {
					t.Fatalf("caller private fact: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestRepeatedNestedCallsPreserveCallerPrivateScalar(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nCALL USER_F\nCALL USER_F\nPRINTV 1/USER_Z\nRETURN\n@USER_F\nCALL USER_H\nRETURN\n@USER_H\nUSER_G=1\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("nested calls lost caller private fact: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}
