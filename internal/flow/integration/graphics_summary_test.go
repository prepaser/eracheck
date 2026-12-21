package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGraphicsSummaryArgumentCompletion(t *testing.T) {
	for _, selector := range []string{"0", "ABS(0)", "MAX(0,0)", "MIN(0,0)", "RAND(0,1)", "RAND(1)", "RAND(2)", "RAND(2)*0"} {
		for _, outcome := range []struct {
			name, body, code string
		}{
			{"nonreturning", "THROW halt", "ERA200"},
			{"returning", "RETURNF 0", "ERA146"},
			{"writing", "USER_X=1\nRETURNF 0", ""},
		} {
			t.Run(selector+"/"+outcome.name, func(t *testing.T) {
				checkGraphicsSummary(t, "GCREATE(1,10,10)", selector, outcome.body, outcome.code, "common", "emuera-em", "emuera-1824")
			})
		}
	}
}

func TestGraphicsSummaryBufferAtCall(t *testing.T) {
	const present, absent = "GCREATE(1,10,10)", "GDISPOSE(0)"
	const stop, write = "THROW halt", "USER_X=1\nRETURNF 0"
	for _, tc := range []struct {
		name, setup, prefix, body, code string
	}{
		{"present", present, "0,0", stop, "ERA200"},
		{"presentWrite", present, "0,0", write, ""},
		{"absent", absent, "0,0", stop, "ERA146"},
		{"absentWrite", absent, "MAX(0,0),0", write, "ERA146"},
		{"unknown", "GDISPOSE(RAND(2))", "0,0", stop, ""},
		{"mixed", absent, "RAND(2),0", stop, ""},
		{"mutatingColor", present, "0,GDISPOSE(0)", stop, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkGraphicsSummary(t, tc.setup, tc.prefix+",0,0,1", tc.body, tc.code, "emuera-em")
		})
	}
}

func TestGraphicsSummaryBranchEvidence(t *testing.T) {
	const main = `IF GCREATED(0)
USER_R=STEP_A()
PRINTV 1/USER_X
ELSE
USER_R=STEP_A()
PRINTV 1/USER_X
ENDIF`
	root := graphicsSummaryProject(t, main, "0,0,0,0,1", "THROW halt")
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	ds := result.Diagnostics
	if len(ds) != 2 || ds[0].Line != 6 || ds[0].Code != "ERA200" || !strings.Contains(ds[0].Message, "unreachable region") || ds[1].Line != 9 || ds[1].Code != "ERA146" {
		t.Fatalf("unexpected branch diagnostics: %+v", ds)
	}
}

func TestGraphicsSummarySIFBranchEvidence(t *testing.T) {
	for _, tc := range []struct{ condition, code string }{
		{"!GCREATED(0)", "ERA146"},
		{"GCREATED(0)", ""},
		{"!GCREATED(1)", ""},
		{"!GCREATED(RAND(2))", ""},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			main := "SIF " + tc.condition + "\nUSER_R=STEP_A()\nPRINTV 1/USER_X"
			root := graphicsSummaryProject(t, main, "0,0,0,0,1", "USER_X=1\nRETURNF 0")
			checkGraphicsDiagnostics(t, root, tc.code, 6, "emuera-em")
		})
	}
}

func graphicsSummaryProject(t *testing.T, main, prefix, body string) string {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM USER_X\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("TextDrawingMode:TEXTRENDERER\n"), 0o600)
	source := "@MAIN\n#DIM USER_R\nUSER_X=0\n" + main + "\nRETURN\n@STEP_A()\n#FUNCTION\nRETURNF GCLEAR(" + prefix + ", SIDE_A())\n@SIDE_A()\n#FUNCTION\n" + body + "\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	return root
}

func checkGraphicsSummary(t *testing.T, setup, prefix, body, code string, engines ...string) {
	t.Helper()
	main := "USER_R=GCREATE(0,10,10)\nUSER_R=" + setup + "\nUSER_R=STEP_A()\nPRINTV 1/USER_X"
	root := graphicsSummaryProject(t, main, prefix, body)
	checkGraphicsDiagnostics(t, root, code, 7, engines...)
}

func checkGraphicsDiagnostics(t *testing.T, root, code string, line int, engines ...string) {
	t.Helper()
	for _, engine := range engines {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range result.Diagnostics {
			if d.Code != "ERA146" && d.Code != "ERA200" {
				continue
			}
			if d.Code != code || d.Line != line || code == "ERA200" && !strings.Contains(d.Message, "unreachable region") || found {
				t.Fatalf("%s: unexpected diagnostic: %+v", engine, result.Diagnostics)
			}
			found = true
		}
		if found != (code != "") {
			t.Fatalf("%s: expected %s at line %d: %+v", engine, code, line, result.Diagnostics)
		}
	}
}
