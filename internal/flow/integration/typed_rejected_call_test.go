package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTypedRejectedCallStopsCaller(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, assignment, prefix string
			division                 bool
		}{
			{"wrong argument", "USER_N=STRLENS(USER_F())", "", false},
			{"wrong destination", "USER_N=TOSTR(USER_F())", "", false},
			{"valid", "USER_N=ABS(USER_F())", "", true},
			{"skipped statement", "USER_N=STRLENS(USER_F())", "SIF 0\n", true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\n" + tc.prefix + tc.assignment + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				line := 6
				if tc.prefix != "" {
					line++
				}
				if err != nil || hasDiagnostic(result, "ERA146", line) != tc.division {
					t.Fatalf("division=%v: %v, %+v", tc.division, err, result.Diagnostics)
				}
			})
		}
	}
}

func TestTypedRejectedCallWithFormalsAndStringReturn(t *testing.T) {
	for _, test := range []struct{ assignment, header, errorCode string }{
		{"USER_N=STRLENS(USER_F(1))", "@USER_F(ARG)\n#FUNCTION\nRETURNF 1", "ERA178"},
		{"USER_N=TOSTR(USER_F(1))", "@USER_F(ARG)\n#FUNCTION\nRETURNF 1", "ERA148"},
		{"USER_N=ABS(USER_F())", "@USER_F()\n#FUNCTIONS\nRETURNF \"value\"", "ERA178"},
	} {
		t.Run(test.assignment+test.errorCode, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\n" + test.assignment + "\nPRINTV 1/USER_Z\nRETURN\n" + test.header + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, test.errorCode, 5) || hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("typed rejection: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTypedRejectedCallRespectsWrapperShadow(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_N=STRLENS(USER_F(1))\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\n#FUNCTION\nRETURNF 1\n@STRLENS(ARG)\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA146", 6) || hasDiagnostic(result, "ERA178", 5) {
		t.Fatalf("shadowed wrapper: %v, %+v", err, result.Diagnostics)
	}
}
