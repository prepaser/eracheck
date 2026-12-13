package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalInputDependencies(t *testing.T) {
	for _, test := range []struct {
		name, local, assignment, input string
		want                           bool
	}{
		{"copied zero", "", "USER_X=USER_Z", "0", false},
		{"copied one", "", "USER_X=USER_Z", "1", true},
		{"string local zero", "#DIMS USER_S\n", "USER_X=USER_Z", "0", false},
		{"string local one", "#DIMS USER_S\n", "USER_X=USER_Z", "1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n#DIM USER_B\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\nUSER_Z=" + test.input + "\nUSER_B=0\nUSER_G=0\nUSER_N=USER_F(0)\nIF USER_G==1\nPRINTV 1/USER_B\nENDIF\nRETURN\n@USER_F(USER_I)\n#FUNCTION\n#DIM USER_I\n#DIM USER_X\n" + test.local + "USER_G=1\n" + test.assignment + "\nRETURNF 1/USER_X\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 8) != test.want {
				t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalCutRefinesJoin(t *testing.T) {
	for _, test := range []struct {
		name, initial, branch, actual string
		condition                     bool
	}{
		{"faulting branch", "0", "1", "0", false},
		{"completing branch", "0", "1", "1", false},
		{"unreachable branch", "1", "0", "0", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIM USER_B\nUSER_Z=" + test.initial + "\nUSER_B=0\nIF RAND:2\nUSER_N=USER_F(" + test.actual + ")\nUSER_Z=" + test.branch + "\nENDIF\n"
			want := test.actual == "0" && !test.condition
			if test.condition {
				source += "IF USER_Z==0\nPRINTV 1/USER_B\nENDIF\n"
			} else {
				source += "PRINTV 1/USER_Z\n"
			}
			source += "RETURN\n@USER_F(USER_I)\n#FUNCTION\n#DIM USER_I\nRETURNF 1/USER_I\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			line := 11
			if test.condition {
				line = 12
			}
			if err != nil || hasDiagnostic(result, "ERA146", line) != want {
				t.Fatalf("following division = %v: %v, %+v", want, err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalRepeatedFormattedCalls(t *testing.T) {
	for _, test := range []struct {
		skip string
		want bool
	}{{"0", false}, {"1", true}} {
		t.Run(test.skip, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n#DIM USER_B\n"), 0o600)
			source := "@MAIN\nUSER_Z=0\nUSER_B=0\nSKIPDISP 0\nIF RAND:2\nPRINTFORM {USER_F()}\nENDIF\nSKIPDISP " + test.skip + "\nPRINTFORM {USER_F()}\nSKIPDISP 0\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF 1/USER_Z\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 11) != test.want {
				t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}
