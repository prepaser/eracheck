package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFollowsSymlinkToRegularSource(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target.erb")
	link := filepath.Join(root, "main.erb")
	if err := os.WriteFile(target, []byte("@MAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: link})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Project.Sources()) != 1 || len(result.Candidates) != 0 {
		t.Fatalf("symlink source result = sources %d candidates %#v", len(result.Project.Sources()), result.Candidates)
	}
}
