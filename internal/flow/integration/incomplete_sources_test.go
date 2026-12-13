package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"os"
	"path/filepath"
	"testing"
)

func TestIncompleteSourcesDoNotProveMissingFunctions(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		for _, failure := range []string{"decode", "read"} {
			t.Run(level+"/"+failure, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nCALL HIDDEN\nPRINTV VALUE()\n"), 0o600)
				path := filepath.Join(root, "hidden.erb")
				code := "ERA001"
				if failure == "decode" {
					mustWriteFile(t, path, []byte{0xff, 0xfe, 0x00}, 0o600)
				} else {
					code = "ERA000"
					mustWriteFile(t, path, []byte("@HIDDEN\nRETURN\n@VALUE\n#FUNCTION\nRETURNF 1\n"), 0o600)
					if err := os.Chmod(path, 0); err != nil {
						t.Fatal(err)
					}
					if _, err := os.ReadFile(path); err == nil {
						t.Skip("source remains readable with no permission bits")
					}
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == code
					if diagnostic.Code == "ERA100" || diagnostic.Code == "ERA177" {
						t.Fatalf("missing-source content was treated as absent: %+v", diagnostic)
					}
				}
				if !found {
					t.Fatalf("lost loading error %s: %+v", code, result.Diagnostics)
				}
			})
		}
	}
}
