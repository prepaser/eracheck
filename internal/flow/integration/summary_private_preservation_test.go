package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPrivateFactPreservedAcrossPrintAndNestedCall(t *testing.T) {
	for _, body := range []string{"PRINTL safe", "SIF 1\nCALL USER_H", "IF 1\nCALL USER_H\nENDIF", "REPEAT 1\nCALL USER_H\nREND"} {
		t.Run(body, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nCALL USER_F\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n" + body + "\nRETURN\n@USER_H\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("private fact lost: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}
