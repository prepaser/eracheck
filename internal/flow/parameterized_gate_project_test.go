package flow

import (
	"path/filepath"
	"testing"
)

func TestAnalyzerProducesPreflightParameterizedGate(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@CHECK(ARG = 100)\n#FUNCTION\nRETURNF ARG ? ARG # 0\n"), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	gate := project.functionSummaries["CHECK"].ParameterizedGate
	if _, ok := gate.EvaluateLiteralZero(); !ok {
		t.Fatal("test gate was not certified")
	}
}
