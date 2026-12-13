package integration

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestNamedSetterPublishesOnlyCertifiedExactTarget(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#DIM VALUE
#DIM OTHER
VALUE = 1
OTHER = 0
SETVAR "VALUE", 0
IF VALUE
PRINTL dead
ENDIF
IF OTHER
PRINTL dead
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if !slices.Contains(lines, 7) {
		t.Fatalf("ERA200 lines = %v, diagnostics = %#v", lines, result.Diagnostics)
	}
}

func TestNamedGetterFeedsCertifiedCondition(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nVALUE = 0\nIF GETVAR(\"VALUE\")\nPRINTL dead\nENDIF\n"
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 4) {
		t.Fatalf("GETVAR condition was not certified: %#v", result.Diagnostics)
	}
}

func TestNamedGetterFeedsCertifiedFailureChecks(t *testing.T) {
	const setup = "@MAIN\n#DIM ZERO\n#DIM INDEX\n#DIM VALUES, 2\nZERO = 0\nINDEX = 3\n"
	for _, test := range []struct {
		command, code string
	}{
		{`PRINTV 1 / GETVAR("ZERO")`, "ERA146"},
		{`PRINTV VALUES:(GETVAR("INDEX"))`, "ERA138"},
	} {
		t.Run(test.code, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(setup+test.command+"\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, test.code, 7) {
				t.Fatalf("GETVAR failure was not certified: %#v", result.Diagnostics)
			}
		})
	}
}
