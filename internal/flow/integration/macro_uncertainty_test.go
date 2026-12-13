package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"os"
	"path/filepath"
	"testing"
)

func TestUnknownCrossFileMacroPreservesConditionalStructure(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:NO\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "one.ERH"), []byte("#DEFINE FLAG 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "two.ERH"), []byte("#DEFINE FLAG__UNCERTAIN_MACRO 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, testMainFile), []byte("@MAIN\nIF FLAG\nVALUE = 1\nENDIF\nIF VALUE == 1\nPRINTL impossible\nENDIF\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA022" || diagnostic.Code == "ERA200" {
			t.Fatalf("ambiguous conditional acquired a structural/value conclusion: %+v", r.Diagnostics)
		}
	}
}
