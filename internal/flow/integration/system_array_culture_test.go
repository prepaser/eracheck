package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestUnrelatedCultureAmbiguityDoesNotHideSystemArrayFault(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"emuera.config": "\ufeff大文字小文字の違いを無視する:YES\n",
		"a.erb":         "@USER_Mix\nRETURN\n@OTHER\n#DIM UserMix\nRETURN\n",
		"b.erb":         "@MAIN\nFLAG:2=0\nIF 1/(FLAG:2-0)\nRETURN\nENDIF\nRETURN\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "medium", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" && diagnostic.Line == 3 {
			return
		}
	}
	t.Fatalf("division not detected: %+v", result.Diagnostics)
}
