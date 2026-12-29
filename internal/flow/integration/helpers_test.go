package integration

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/flow/internal/testsupport"
	"github.com/prepaser/eracheck/internal/model"
)

const testMainFile = "main.erb"

const (
	Error = analyzer.Error
	Warn  = analyzer.Warn
	Info  = analyzer.Info
)

type Options = model.Config
type Diagnostic = analyzer.Diagnostic
type Result = analyzer.Result

func mustMkdirAll(t testing.TB, path string, permission fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, permission); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t testing.TB, path string, permission fs.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, permission); err != nil {
		t.Fatal(err)
	}
}

func mustWriteFile(t testing.TB, path string, data []byte, permission fs.FileMode) {
	t.Helper()
	if err := testsupport.WriteFile(path, data, permission); err != nil {
		t.Fatal(err)
	}
}

func analyzeSource(t *testing.T, source string, options analyzer.Options) analyzer.Result {
	t.Helper()
	return analyzeMain(t, []byte(source), 0o600, options)
}

func analyzeMain(t *testing.T, data []byte, mode fs.FileMode, options Options) Result {
	t.Helper()
	return analyzeMainIn(t, t.TempDir(), data, mode, options)
}

func analyzeWithFile(t *testing.T, name, text, main string, mode fs.FileMode, options Options) Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, name), []byte(text), mode)
	return analyzeMainIn(t, root, []byte(main), mode, options)
}

func analyzeMainIn(t *testing.T, root string, data []byte, mode fs.FileMode, options Options) Result {
	t.Helper()
	mustWriteFile(t, filepath.Join(root, testMainFile), data, mode)
	result, err := analyzer.AnalyzeWithOptions(root, options)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func Analyze(root string) (analyzer.Result, error) {
	return analyzer.Analyze(root)
}

func AnalyzeWithOptions(root string, options model.Config) (analyzer.Result, error) {
	return analyzer.AnalyzeWithOptions(root, options)
}

func hasDiagnostic(result analyzer.Result, code string, line int) bool {
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code && diagnostic.Line == line {
			return true
		}
	}
	return false
}

func hasAnyDiagnostic(result analyzer.Result, code string) bool {
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code {
			return true
		}
	}
	return false
}

func assertNoUnexpectedErrors(t testing.TB, result analyzer.Result, allowedCodes ...string) {
	t.Helper()
	for _, diagnostic := range result.Diagnostics {
		if (diagnostic.Severity == analyzer.Error || diagnostic.Code == "ERA042") && !slices.Contains(allowedCodes, diagnostic.Code) {
			t.Fatalf("unexpected diagnostic: %+v; diagnostics: %+v", diagnostic, result.Diagnostics)
		}
	}
}

func era200Lines(result Result) map[int]bool {
	lines := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines[diagnostic.Line] = true
		}
	}
	return lines
}

func diagnosticLines(diagnostics []Diagnostic, code string) []int {
	var lines []int
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			lines = append(lines, diagnostic.Line)
		}
	}
	return lines
}
