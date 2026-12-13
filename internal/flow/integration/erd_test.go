package integration

import (
	"os"
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestBoundERDTableReachesFlowFormalIndexCheck(t *testing.T) {
	root := t.TempDir()
	mustMkdirAll(t, filepath.Join(root, "ERB"), 0o700)
	mustWriteFile(t, filepath.Join(root, "ERB", "global.ERH"), []byte("#DIM GLOBAL TABLE,2\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", "main.ERB"), []byte("@F(TABLE:\"BAD\")\nRETURN\n@MAIN\nRETURN\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), []byte("5,BAD\n"), 0o600)
	for _, level := range []string{"light", "full"} {
		t.Run(level, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA176", 1) {
				t.Fatalf("out-of-range ERD formal index was not rejected at %s: %#v", level, result.Diagnostics)
			}
		})
	}
}

func TestObservedERDReadFailureKeepsTableUnknown(t *testing.T) {
	for _, test := range []struct {
		name, kind, config string
		exclude            []string
		readError, missing bool
	}{
		{name: "dangling", kind: "dangling", readError: true},
		{name: "nested dangling", kind: "nested", readError: true},
		{name: "regular", kind: "regular"},
		{name: "symlink", kind: "symlink"},
		{name: "absent", missing: true},
		{name: "disabled", kind: "dangling", config: "Use ERD:NO\n", missing: true},
		{name: "excluded", kind: "dangling", exclude: []string{"ERB/TABLE.ERD"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			erb := filepath.Join(root, "ERB")
			mustMkdirAll(t, erb, 0o700)
			mustMkdirAll(t, filepath.Join(root, "CSV"), 0o700)
			mustWriteFile(t, filepath.Join(erb, "global.ERH"), []byte("#DIM GLOBAL TABLE,2\n"), 0o600)
			mustWriteFile(t, filepath.Join(erb, "main.ERB"), []byte("@F(TABLE:\"KEY\")\nRETURN\n@MAIN\nRETURN\n"), 0o600)
			if test.config != "" {
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(test.config), 0o600)
			}
			path := filepath.Join(erb, "TABLE.ERD")
			if test.kind == "nested" {
				mustMkdirAll(t, filepath.Join(erb, "nested"), 0o700)
				path = filepath.Join(erb, "nested", "TABLE.ERD")
			}
			switch test.kind {
			case "regular":
				mustWriteFile(t, path, []byte("0,KEY\n"), 0o600)
			case "symlink":
				mustWriteFile(t, filepath.Join(erb, "table-data"), []byte("0,KEY\n"), 0o600)
				if err := os.Symlink("table-data", path); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			case "dangling", "nested":
				if err := os.Symlink("missing.ERD", path); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Exclude: test.exclude})
			if err != nil {
				t.Fatal(err)
			}
			gotReadError := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA000" && diagnostic.File == path {
					gotReadError = true
				}
			}
			if gotReadError != test.readError || test.name != "excluded" && hasDiagnostic(result, "ERA176", 1) != test.missing {
				t.Fatalf("unexpected ERD diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}
