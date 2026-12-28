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
		{"opaque syntax", "CUSTOM raw (", "emuera-em", "closed", "", map[string]bool{"CUSTOM": true}},
		{"unknown syntax", "CUSTOM raw (", "emuera-em", "open", "ERA104", nil},
		{"builtin collision division", "PRINTV 1/0", "emuera-em", "closed", "ERA146", map[string]bool{"PRINTV": true}},
		{"builtin collision function", "PRINTV MISSING()", "emuera-em", "closed", "ERA177", map[string]bool{"PRINTV": true}},
		{"old html grammar", `HTML_PRINT "a"+'hello`, "emuera-1824", "closed", "ERA159", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n"+tc.source+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: tc.world, AnalysisLevel: "full", Builtins: tc.builtins})
			if err != nil {
				t.Fatal(err)
			}
			for _, code := range []string{"ERA103", "ERA104", "ERA213", "ERA146", "ERA155", "ERA159", "ERA177"} {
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
		{`PRINTV "a"+'hello MISSING()`, "ERA159", false},
		{`PRINTV "a"+'hello'`, "ERA159", false},
		{`PRINTV 'a,b'`, "ERA159", true},
		{`HTML_PRINT "a"+'hello MISSING()`, "ERA177", false},
		{`PRINTV MISSING()+'hello`, "ERA177", true},
		{`PRINTV TOSTR(1/0)+'hello`, "ERA146", true},
		{`PRINTV 1/0+'hello`, "ERA146", false},
		{`PRINTV "a"+'全角　空白`, "ERA159", false},
		{`HTML_PRINT "a"+'literal \@`, "ERA159", false},
		{`PRINTV "a"+'hello, MISSING()`, "ERA177", true},
		{`PRINTV 'hello\`, "ERA159", true},
		{`PRINTV 'hello\,`, "ERA159", false},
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
