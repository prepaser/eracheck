package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFirstOperandFaultStopsLaterAccess(t *testing.T) {
	for _, tc := range []struct{ statement, code, message string }{
		{"POWER USER_A:USER_Y,1/USER_X,3", "ERA146", ""},
		{"USER_A:USER_Y=USER_A:(USER_Y+2)", "ERA138", "6..6"},
		{"USER_A:USER_Y=1/0", "ERA146", "literal"},
		{"PRINTV 1/USER_X,1/USER_Z", "ERA146", ""},
		{"PRINTV 1/USER_X,USER_A:3", "ERA138", "literal"},
	} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Y\n#DIM USER_Z\n#DIM USER_A,3\nSKIPDISP 0\nUSER_X=0\nUSER_Y=4\n" + tc.statement + "\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
		r, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
		if err != nil || len(r.Diagnostics) != 1 || !hasDiagnostic(r, tc.code, 9) || !strings.Contains(r.Diagnostics[0].Message, tc.message) {
			t.Fatalf("%s: error=%v diagnostics=%+v", tc.statement, err, r.Diagnostics)
		}
	}
}

func TestTerminalCallOperandOrder(t *testing.T) {
	for _, tc := range []struct {
		expression string
		line       int
	}{
		{"USER_F(USER_G(1))", 5},
		{"USER_F(USER_G(2))", 6},
		{"USER_G(1)&&USER_F(0)", 6},
		{"USER_G(2)&&USER_F(0)", 5},
		{"USER_G(1)?USER_F(0)#1", 6},
		{"USER_G(1)?1#USER_F(0)", 5},
	} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV " + tc.expression + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM USER_A\nRETURNF 1/USER_A\n@USER_G(USER_B)\n#FUNCTION\n#DIM USER_B\nRETURNF USER_B-1\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
		r, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
		if err != nil || !hasDiagnostic(r, "ERA146", tc.line) || hasDiagnostic(r, "ERA146", 11-tc.line) {
			t.Fatalf("%s: err=%v diagnostics=%+v", tc.expression, err, r.Diagnostics)
		}
	}
}

func TestInvalidTargetPrecedesNestedCall(t *testing.T) {
	source := "@MAIN\nSKIPDISP 0\nPRINTV USER_F()\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_A,2\nUSER_A:5=USER_H(0)\nRETURNF 1\n@USER_H(USER_X)\n#FUNCTION\n#DIM USER_X\nRETURNF 1/USER_X\n"
	r := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if hasDiagnostic(r, "ERA146", 3) || !hasDiagnostic(r, "ERA138", 8) {
		t.Fatalf("diagnostics=%+v", r.Diagnostics)
	}
}

func TestCallAndOperandShareFirstFault(t *testing.T) {
	for _, tc := range []struct{ statement, code, cause string }{
		{"PRINTV USER_F(1),USER_F(0),1/0", "ERA146", "literal"},
		{"PRINTFORM {USER_F(0)}{1/0}", "ERA146", "literal"},
		{"USER_X=USER_F(0)+1/0", "ERA146", "literal"},
		{"PRINTV USER_F(0),1/USER_Z", "ERA146", "in USER_F"},
		{"PRINTV USER_F(1),1/USER_Z", "ERA146", "zero"},
		{"PRINTV USER_F(1),USER_A:USER_I", "ERA138", "bounds"},
		{"USER_X=USER_F(0)/USER_Z", "ERA146", "zero"},
		{"IF USER_F(0)&&1/USER_Z\nPRINTL inside\nENDIF", "ERA146", "in USER_F"},
		{"SIF USER_F(0)\nPRINTL inside", "ERA146", "in USER_F"},
		{"WHILE USER_F(0)+1/0\nBREAK\nWEND", "ERA146", "literal"},
	} {
		source := "@MAIN\n#DIM USER_A,3\n#DIM USER_I\n#DIM USER_Z\n#DIM USER_X\nUSER_Z=0\nUSER_I=4\nSKIPDISP 0\n" + tc.statement + "\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_M)\n#FUNCTION\n#DIM USER_M\nRETURNF 1/USER_M\n"
		r := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
		if len(r.Diagnostics) != 1 || !hasDiagnostic(r, tc.code, 9) || !strings.Contains(r.Diagnostics[0].Message, tc.cause) || (tc.cause == "zero" && strings.Contains(r.Diagnostics[0].Message, "in USER_F")) {
			t.Fatalf("%s: %+v", tc.statement, r.Diagnostics)
		}
	}
}
