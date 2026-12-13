package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestSkipDisplayRestoresSavedStateAfterNoSkip(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_ZERO
USER_ZERO = 0
SKIPDISP 1
NOSKIP
PRINTV 1 / USER_ZERO
ENDNOSKIP
PRINTV 1 / USER_ZERO
RETURN
`), 0o600)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if len(lines) != 1 || lines[0] != 6 {
				t.Fatalf("division lines = %v: %+v", lines, result.Diagnostics)
			}
		})
	}
}

func TestSkipDisplayPreservesCertifiedNonEngineCall(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM OTHER\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@TOUCH
OTHER = 1
@MAIN
#DIM USER_ZERO
USER_ZERO = 0
SKIPDISP 1
CALL TOUCH
PRINTV 1 / USER_ZERO
SKIPDISP 0
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("certified call lost SKIPDISP state: %+v", result.Diagnostics)
		}
	}
}
