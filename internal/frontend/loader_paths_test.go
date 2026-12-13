package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCaseInsensitivePathsRetainIntermediateCollision(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"CSV", "csv"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "csv", "_Rename.csv"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, filepath.Join("CSV", "_Rename.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if !ambiguous || len(paths) != 1 || paths[0] != filepath.Join(root, "csv", "_Rename.csv") {
		t.Fatalf("paths=%v ambiguous=%v", paths, ambiguous)
	}
	paths, err = caseInsensitivePaths(root, filepath.Join("CSV", "_Rename.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if paths != nil {
		t.Fatalf("ambiguous path was treated as definite: %v", paths)
	}
}

func TestSourceOrderNeedsTaintUsesResolvedRootForSymlink(t *testing.T) {
	target := t.TempDir()
	erb := filepath.Join(target, "ERB")
	if err := os.Mkdir(erb, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(erb, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "project")
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}
	request := Request{
		Root:   root,
		Engine: "emuera-em",
		Runtime: RuntimeConfig{
			SortWithFilename: model.TriEnabled,
		},
	}
	if sourceOrderNeedsTaint(request, []model.SourceFile{{Path: path}}) {
		t.Fatal("resolved root was treated as an uncertain source order")
	}
}
