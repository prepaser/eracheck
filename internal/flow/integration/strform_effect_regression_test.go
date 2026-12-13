package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestStrformHiddenEffectsThroughAnalyze(t *testing.T) {
	for _, test := range []struct {
		name, statement string
		preserves       bool
	}{
		{"assignment", `TEXT '= STRFORM("{MUTATE()}")`, false},
		{"button", `PRINTBUTTON STRFORM("{MUTATE()}"), 1`, false},
		{"html", `HTML_PRINT STRFORM("{MUTATE()}")`, false},
		{"nested", `PRINTFORM %STRFORM("{MUTATE()}")%`, false},
		{"unknown", `TEXT '= STRFORM(ARGS)`, false},
		{"later-call", "TEXT '= STRFORM(\"{MUTATE()}\")\nPRINTV ABS(1)", false},
		{"literal", `TEXT '= STRFORM("plain")`, true},
		{"builtin", `TEXT '= STRFORM("{ABS(1)}")`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
			source := "@MAIN\n#DIMS TEXT\nVALUE = 0\n" + test.statement + "\nPRINTV 1 / VALUE\nIF VALUE == 0\nPRINTL stale\nENDIF\n@MUTATE\n#FUNCTION\nVALUE = 1\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-1824", "emuera-em"} {
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 5+strings.Count(test.statement, "\n")); got != test.preserves {
					t.Errorf("%s ERA146 = %v, want %v: %+v", engine, got, test.preserves, result.Diagnostics)
				}
			}
		})
	}
}

func TestStrformShadowedBuiltinInvalidatesState(t *testing.T) {
	source := "@MAIN\n#DIMS USER_X\nVALUE = 0\nUSER_X '= STRFORM(\"{ABS(1)}\")\nIF VALUE == 0\nPRINTL stale\nENDIF\n@ABS(ARG)\n#FUNCTION\nVALUE = 1\nRETURNF 1\n"
	for _, engine := range []string{"common", "emuera-1824", "emuera-em"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA200", 5) {
				t.Fatalf("shadowed ABS preserved stale state: %#v", result.Diagnostics)
			}
		})
	}
}
