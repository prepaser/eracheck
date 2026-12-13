package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestHTMLStringLinesWidthCallEffects(t *testing.T) {
	for _, test := range []struct {
		name, text, condition string
		want                  bool
	}{
		{"empty", `""`, "true", false},
		{"unknown", "ARGS", "", false},
		{"nonempty", `"x"`, "false", true},
		{"nonempty multiline", `"<br>x"`, "false", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM USER_X\n"), 0o600)
			source := "@MAIN(ARGS)\n#DIM USER_N\nUSER_X = 0\nUSER_N = HTML_STRINGLINES(" + test.text + ",MUTATE())\nPRINTV 1/(USER_X-1)\nRETURN\n@MUTATE\n#FUNCTION\nUSER_X = 1\nRETURNF 1000\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", 5); got != test.want {
				t.Fatalf("ERA146 = %t, want %t: %#v", got, test.want, result.Diagnostics)
			}
			source = strings.Replace(source, "PRINTV 1/(USER_X-1)", "IF USER_X == 0\nPRINTL body\nENDIF", 1)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err = AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			got := ""
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 5 {
					if diagnostic.Proof == nil {
						t.Fatalf("missing condition proof: %#v", diagnostic)
					}
					if strings.Contains(diagnostic.Message, "provably true") {
						got = "true"
					} else if strings.Contains(diagnostic.Message, "provably false") {
						got = "false"
					} else {
						t.Fatalf("unexpected condition diagnostic: %#v", diagnostic)
					}
				}
			}
			if got != test.condition {
				t.Fatalf("condition = %q, want %q: %#v", got, test.condition, result.Diagnostics)
			}
		})
	}
}

func TestHTMLStringLinesRepeatedWidthDoesNotCertifySingleCall(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM USER_X\n"), 0o600)
	source := `@MAIN
#DIM USER_N
USER_X = 0
USER_N = HTML_STRINGLINES("<br>x",MUTATE(USER_X))
PRINTV 1/(USER_X-1)
IF USER_X == 1
PRINTL body
ENDIF
RETURN
@MUTATE(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
USER_REF += 1
RETURNF 1000
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 && diagnostic.Message == "condition is provably true from abstract data flow" {
			t.Fatalf("repeated width was modeled as a single call: %#v", result.Diagnostics)
		}
	}
}

func TestHTMLStringLinesProgressControlsContinuation(t *testing.T) {
	for _, test := range []struct {
		name, markup, width string
		stalls              bool
	}{
		{"newline", `"\n"`, "0", false},
		{"entity", `"&#10;"`, "0", false},
		{"styled newline", `"<b>\n</b>"`, "0", false},
		{"lowercase break", `"<br>"`, "0", false},
		{"uppercase break", `"<BR>"`, "2", true},
		{"break followed by uppercase", `"<br><BR>"`, "2", true},
		{"open tag before break", `"<b><br>"`, "2", true},
		{"balanced tag around break", `"<b><br></b>"`, "2", false},
		{"balanced tag before break", `"<b></b><br>"`, "2", false},
		{"invalid entity", `"&bogus;"`, "2", true},
		{"invalid entity with computed width", `"&bogus;"`, "USER_Z+2", true},
		{"spaced break", `"<br >"`, "0", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nUSER_N=HTML_STRINGLINES(" + test.markup + "," + test.width + ")\nPRINTV 1/USER_Z\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA178", 6); got != test.stalls {
				t.Errorf("nonprogress diagnostic = %t, want %t: %#v", got, test.stalls, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA146", 7); got == test.stalls {
				t.Errorf("following division diagnostic = %t, want %t: %#v", got, !test.stalls, result.Diagnostics)
			}
		})
	}
}

func TestHTMLStringLinesInvalidEntityWaitsForWidth(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV HTML_STRINGLINES(\"&bogus;\",1/USER_Z)\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA178", 5) || !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("width evaluation must precede entity decoding: %#v", result.Diagnostics)
	}
}
