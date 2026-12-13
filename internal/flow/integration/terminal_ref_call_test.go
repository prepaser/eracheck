package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalRefCallAliasAndDisjoint(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		failed       bool
	}{
		{"aliased", "USER_TABLE", true},
		{"disjoint", "USER_OTHER", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_TABLE,2\n#DIM USER_OTHER,2\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1=7\nUSER_OTHER:1=3\nUSER_N=USER_F(USER_TABLE," + tc.second + ")\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_B)\n#FUNCTION\n#DIM REF USER_A\n#DIM REF USER_B\nUSER_A:1=USER_A:1-7\nRETURNF 1/USER_B:1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalRefSequenceUsesEarlierWrite(t *testing.T) {
	for _, tc := range []struct {
		name, written string
		failed        bool
	}{
		{"same location", "USER_TABLE", true},
		{"disjoint location", "USER_OTHER", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_TABLE,2\n#DIM USER_OTHER,2\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1=7\nUSER_OTHER:1=3\nSKIPDISP 0\nPRINTV USER_SET(" + tc.written + "),USER_F(USER_TABLE)\nPRINTV 1/USER_Z\nRETURN\n@USER_SET(USER_A)\n#FUNCTION\n#DIM REF USER_A\nUSER_A:1=0\nRETURNF 1\n@USER_F(USER_B)\n#FUNCTION\n#DIM REF USER_B\nRETURNF 1/USER_B:1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalRefCallGlobalAlias(t *testing.T) {
	for _, body := range []string{"USER_A:1=0\nRETURNF 1/USER_TABLE:1", "USER_TABLE:1=0\nRETURNF 1/USER_A:1"} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_TABLE,2\n"), 0o600)
		source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=0\nUSER_TABLE:1=7\nUSER_N=USER_F(USER_TABLE)\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM REF USER_A\n" + body + "\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
		if err != nil || !hasDiagnostic(result, "ERA146", 6) || hasDiagnostic(result, "ERA146", 7) {
			t.Fatalf("body %s: %v, %+v", body, err, result.Diagnostics)
		}
	}
}
