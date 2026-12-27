package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOpaqueCommandOperands(t *testing.T) {
	for _, tc := range []struct {
		name, source, engine, world, want string
		builtins                          map[string]bool
	}{
		{"unknown closed", "PRINNTL MISSING(1/0)", "common", "closed", "ERA103", nil},
		{"unknown open", "CUSTOM MISSING(1/0)", "common", "open", "ERA104", nil},
		{"extension", "CUSTOM MISSING(1/0)", "common", "closed", "", map[string]bool{"CUSTOM": true}},
		{"unavailable", "PLAYSOUND 1/0", "emuera-1824", "closed", "ERA213", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n"+tc.source+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: tc.world, AnalysisLevel: "full", Builtins: tc.builtins})
			if err != nil {
				t.Fatal(err)
			}
			for _, code := range []string{"ERA103", "ERA104", "ERA213", "ERA146", "ERA177"} {
				if got := hasDiagnostic(result, code, 2); got != (code == tc.want) {
					t.Fatalf("%s: got %v; diagnostics: %+v", code, got, result.Diagnostics)
				}
			}
		})
	}
}

func TestPrintValueEscapedCommaArguments(t *testing.T) {
	for _, tc := range []struct {
		source, code string
		want         bool
	}{
		{`PRINTV 'text\,,1`, "ERA156", false},
		{`PRINTV 'text,,1`, "ERA156", true},
		{`HTML_PRINT 'text\,MISSING()`, "ERA177", false},
		{`HTML_PRINT 'text\,,1`, "ERA156", false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n"+tc.source+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, tc.code, 2) != tc.want {
				t.Fatalf("diagnostics: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestExtensionCommandInvalidatesVariableFacts(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X\nUSER_X = 0\nCUSTOM text\nPRINTV 1/USER_X\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Builtins: map[string]bool{"CUSTOM": true}})
	if err != nil || hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("diagnostics: %v, %+v", err, result.Diagnostics)
	}
}
