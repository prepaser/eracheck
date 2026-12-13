package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIncrementCallGeneralFormals(t *testing.T) {
	for _, test := range []struct{ header, declaration, actual string }{
		{"USER_P", "#DIM USER_P\n", "1"},
		{"USER_P=1", "#DIM USER_P\n", ""},
		{"ARG:0,ARG:1", "", "1,2"},
	} {
		t.Run(test.header, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nUSER_N=USER_F(" + test.actual + ")\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(" + test.header + ")\n#FUNCTION\n" + test.declaration + "USER_G++\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("formal post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestIncrementReturnGlobalDestination(t *testing.T) {
	for _, body := range []string{"RETURNF ++USER_G", "USER_G++\nRETURNF USER_G"} {
		t.Run(body, func(t *testing.T) {
			for _, variable := range []string{"USER_N", "USER_G"} {
				t.Run(variable, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_N\n"), 0o600)
					source := "@MAIN\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nUSER_N=USER_F()\nIF " + variable + "!=1\nPRINTV 1/USER_Z\nENDIF\nIF " + variable + "==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\n" + body + "\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
					if err != nil || hasDiagnostic(result, "ERA146", 7) || !hasDiagnostic(result, "ERA146", 10) {
						t.Fatalf("global return: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		})
	}
}

func TestRawIncrementCallFormals(t *testing.T) {
	for _, test := range []struct{ formal, actual, declaration string }{
		{"ARG=1", "", ""}, {"ARG", "1", ""},
		{"USER_P", "1", "#DIM USER_P\n"}, {"ARG:0,ARG:1", "1,2", ""},
	} {
		t.Run(test.formal, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIMS USER_S\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nUSER_S={USER_F(" + test.actual + ")}\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(" + test.formal + ")\n#FUNCTION\n" + test.declaration + "USER_G++\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("raw formal post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestConditionalRawCallPreservesUnrelatedFact(t *testing.T) {
	for _, guard := range []string{"0", "1"} {
		for _, body := range []string{"USER_G++\nRETURNF 1", "RETURNF ++USER_G"} {
			t.Run(guard+body, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n"), 0o600)
				source := "@MAIN\n#DIMS USER_S\n#DIM USER_T\nUSER_T=" + guard + "\nUSER_G=1\nUSER_Z=0\nUSER_S = \\@USER_T?{USER_F()}#none\\@\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\n" + body + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil || !hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("conditional preservation: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestIncrementPostRejectsMutatingActual(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\n#DIM USER_N\nUSER_G=0\nUSER_N=USER_F(++USER_G)\nIF USER_G==1\nPRINTL wrong\nENDIF\nRETURN\n@USER_F(ARG)\n#FUNCTION\nUSER_G++\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 5 && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("mutating actual authorized incorrect post: %+v", result.Diagnostics)
		}
	}
}
