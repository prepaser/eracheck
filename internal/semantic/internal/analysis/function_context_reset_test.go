package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestFileBoundaryDropsFunctionFacts(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"1.erb": "@F\n#FUNCTION\n#DIM CONST LOCALONLY = 0\nRETURNF 0\n",
		"2.erb": "WHILE LOCALONLY\nPRINTL body\nWEND\nLOCALONLY = 1\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, issue := range result.Candidates {
		if filepath.Base(issue.At.File) == "2.erb" && (issue.Code == "ERA134" || issue.Code == "ERA157") {
			t.Fatalf("previous function facts escaped into next file: %+v", issue)
		}
	}
}
