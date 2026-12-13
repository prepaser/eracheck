package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestUnknownTargetWriteDoesNotRestoreImplicitCharacterPost(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(
		"@SET\nCFLAG:0 = 2\nTARGET = RAND:2\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET = RAND:2\nCALL SET\nIF CFLAG:0 != 2\nPRINTV 1/0\nENDIF\n",
	), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 12) {
		t.Fatalf("unknown TARGET write restored an implicit post: %#v", result.Diagnostics)
	}
}

func TestUnknownTargetWithoutCalleeWriteKeepsImplicitCharacterPost(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(
		"@SET\nCFLAG:0 = 2\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET = RAND:2\nCALL SET\nIF CFLAG:0 != 2\nPRINTV 1/0\nENDIF\n",
	), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 11) {
		t.Fatalf("unknown unchanged TARGET lost an exact implicit post: %#v", result.Diagnostics)
	}
}
