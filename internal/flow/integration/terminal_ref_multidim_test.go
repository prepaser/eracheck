package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalRefMultidimensionalAlias(t *testing.T) {
	for _, tc := range []struct {
		name, other string
		failed      bool
	}{
		{"same", "USER_TABLE", true},
		{"different", "USER_OTHER", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_TABLE,2,3\n#DIM USER_OTHER,2,3\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1:2=7\nUSER_OTHER:1:2=3\nUSER_N=USER_F(USER_TABLE," + tc.other + ")\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_B)\n#FUNCTION\n#DIM REF USER_A,0,0\n#DIM REF USER_B,0,0\nUSER_A:1:2=0\nRETURNF 1/USER_B:1:2\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalStringRefMultidimensionalAlias(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		failed       bool
	}{
		{"same", "USER_TABLE", true},
		{"different", "USER_OTHER", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIMS USER_TABLE,2,3\n#DIMS USER_OTHER,2,3\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1:2 '= \"before\"\nUSER_OTHER:1:2 '= \"other\"\nUSER_N=USER_F(USER_TABLE," + tc.second + ",USER_Z)\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_B,USER_X)\n#FUNCTION\n#DIMS REF USER_A,0,0\n#DIMS REF USER_B,0,0\n#DIM USER_X\nUSER_A:1:2 '= \"changed\"\nIF USER_B:1:2==\"changed\"\nRETURNF 1/USER_X\nENDIF\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalStringRefSequence(t *testing.T) {
	for _, tc := range []struct {
		name, written string
		failed        bool
	}{{"same", "USER_TABLE", true}, {"different", "USER_OTHER", false}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIMS USER_TABLE,2,3\n#DIMS USER_OTHER,2,3\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1:2 '= \"before\"\nUSER_OTHER:1:2 '= \"other\"\nSKIPDISP 0\nPRINTV USER_SET(" + tc.written + "),USER_F(USER_TABLE,USER_Z)\nPRINTV 1/USER_Z\nRETURN\n@USER_SET(USER_A)\n#FUNCTION\n#DIMS REF USER_A,0,0\nUSER_A:1:2 '= \"changed\"\nRETURNF 1\n@USER_F(USER_B,USER_X)\n#FUNCTION\n#DIMS REF USER_B,0,0\n#DIM USER_X\nIF USER_B:1:2==\"changed\"\nRETURNF 1/USER_X\nENDIF\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalStringRefSingleFormattedCall(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIMS USER_TABLE,2,3\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1:2 '= \"before\"\nSKIPDISP 0\nPRINTFORM %USER_F(USER_TABLE,USER_Z)%\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_X)\n#FUNCTIONS\n#DIMS REF USER_A,0,0\n#DIM USER_X\nIF USER_A:1:2==\"before\"\nUSER_X=1/USER_X\nENDIF\nRETURNF \"ok\"\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("%v: %+v", err, result.Diagnostics)
	}
}

func TestTerminalNestedRefCall(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		failed       bool
	}{{"same", "USER_TABLE", true}, {"different", "USER_OTHER", false}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_TABLE,2,3\n#DIM USER_OTHER,2,3\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_TABLE:1:2=7\nUSER_OTHER:1:2=3\nUSER_N=USER_F(USER_TABLE," + tc.second + ")\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_B)\n#FUNCTION\n#DIM REF USER_A,0,0\n#DIM REF USER_B,0,0\n#DIM USER_TMP\nUSER_TMP=USER_G(USER_A)\nRETURNF 1/USER_B:1:2\n@USER_G(USER_C)\n#FUNCTION\n#DIM REF USER_C,0,0\nUSER_C:1:2=0\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.failed || hasDiagnostic(result, "ERA146", 10) == tc.failed {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalRefTargetSelectorOrder(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_TABLE,2\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_N=USER_F(USER_TABLE,USER_Z)\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A,USER_X)\n#FUNCTION\n#DIM REF USER_A\n#DIM USER_X\nUSER_A:(1/USER_X)=0\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA146", 6) || hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("%v: %+v", err, result.Diagnostics)
	}
}

func TestTerminalCallerRefNestedActual(t *testing.T) {
	for _, tc := range []struct {
		name, argument string
		line           int
	}{
		{"actual fails", "0", 7},
		{"actual completes", "1", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_A,2\n#DIM USER_Z\n#DIM USER_X\nUSER_Z=0\nSKIPDISP 0\nPRINTV USER_F(USER_A,USER_H(" + tc.argument + "))\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_B,USER_Y)\n#FUNCTION\n#DIM REF USER_B\n#DIM USER_Y\nRETURNF 1\n@USER_H(USER_Q)\n#FUNCTION\n#DIM USER_Q\nRETURNF 1/USER_Q\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || !hasDiagnostic(result, "ERA146", tc.line) || hasDiagnostic(result, "ERA146", 15-tc.line) {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
			if tc.line == 7 {
				for _, d := range result.Diagnostics {
					if d.Line == 7 && d.Code == "ERA146" && !strings.Contains(d.Message, "USER_H") {
						t.Fatalf("failure attached to wrong call: %+v", d)
					}
				}
			}
		})
	}
}

func TestTerminalCallerRefNestedActualWrites(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_A,2\n#DIM USER_Z\nUSER_Z=0\nUSER_A:1=7\nSKIPDISP 0\nPRINTV USER_F(USER_A,USER_SET(USER_A)),USER_READ(USER_A)\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_B,USER_Y)\n#FUNCTION\n#DIM REF USER_B\n#DIM USER_Y\nRETURNF 1\n@USER_SET(USER_C)\n#FUNCTION\n#DIM REF USER_C\nUSER_C:1=0\nRETURNF 1\n@USER_READ(USER_D)\n#FUNCTION\n#DIM REF USER_D\nRETURNF 1/USER_D:1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("%v: %+v", err, result.Diagnostics)
	}
	for _, d := range result.Diagnostics {
		if d.Line == 7 && d.Code == "ERA146" && !strings.Contains(d.Message, "USER_READ") {
			t.Fatalf("failure attached to wrong call: %+v", d)
		}
	}
}
