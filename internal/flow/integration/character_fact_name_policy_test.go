package integration

import (
	"os"
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestExactCaseCharacterBuiltinSpellingDoesNotCaptureOrdinaryArray(t *testing.T) {
	for _, test := range []struct {
		name, statement string
		line            int
	}{
		{"direct", "USER_N = 1 / cflag:0\n", 5},
		{"getvar", "USER_N = 1 / GETVAR(\"cflag:0\")\n", 5},
		{"setvar", "SETVAR \"cflag:0\", 0\nUSER_N = 1 / GETVAR(\"cflag:0\")\n", 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "emuera.config"), []byte("Ignore case:NO\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			source := "@MAIN\n#DIM cflag,2\n#DIM USER_N\ncflag:0 = 0\n" + test.statement
			if err := os.WriteFile(filepath.Join(dir, "main.ERB"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", test.line) {
				t.Fatalf("zero divisor at line %d was not reported: %#v", test.line, result.Diagnostics)
			}
		})
	}
}

func TestModernOrdinalCaseKeepsUnicodeOrdinaryArrayDistinct(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM cſtr,2\n#DIM USER_N\ncſtr:0 = 0\nUSER_N = 1 / cſtr:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, Encoding: "utf-8"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("Unicode ordinary array zero divisor was not reported: %#v", result.Diagnostics)
	}
}
