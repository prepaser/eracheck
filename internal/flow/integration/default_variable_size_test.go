package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOmittedSystemSizesAndExplicitOverrides(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(root, "CSV", testVariableSizeFile), []byte("TFLAG,1500\n"), 0644)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nLOCAL == 0\nTFLAG:100 == 0\nPRINTV FLAG:(-1)\nPRINTV FLAG:9999\nPRINTV FLAG:10000\nPRINTV TFLAG:1200\nPRINTV TFLAG:1500\nRETURN\n"), 0644)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", AnalysisLevel: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA211", 2) || !hasDiagnostic(result, "ERA211", 3) ||
		!hasDiagnostic(result, "ERA137", 4) || hasDiagnostic(result, "ERA137", 5) || !hasDiagnostic(result, "ERA137", 6) ||
		hasDiagnostic(result, "ERA137", 7) || !hasDiagnostic(result, "ERA137", 8) {
		t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
	}
}
