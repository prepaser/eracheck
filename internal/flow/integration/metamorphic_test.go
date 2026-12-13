package integration

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestBOMFunctionDefinitionResolvesStaticCall(t *testing.T) {
	dir := t.TempDir()
	source := append([]byte{0xef, 0xbb, 0xbf}, []byte("@MAIN\nCALL TARGET\n@TARGET\nRETURN\n")...)
	if err := os.WriteFile(filepath.Join(dir, testMainFile), source, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Functions != 2 {
		t.Fatalf("functions = %d, want 2", result.Functions)
	}
	if slices.ContainsFunc(result.Diagnostics, func(diagnostic Diagnostic) bool {
		return diagnostic.Code == "ERA100"
	}) {
		t.Fatalf("BOM source produced undefined static call: %#v", result.Diagnostics)
	}
}
