package flow

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
)

func TestConditionalGroupProjection(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"a.erb": "@FIRST\n[IF A]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n",
		"b.erb": "@SECOND\n[IF B]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Load(frontend.Request{Root: root, Engine: "emuera-em", CaptureProjections: true})
	if err != nil {
		t.Fatal(err)
	}
	choice := map[string]bool{"A": true}
	projected, ok := frontend.Reproject(loaded, choice)
	if !ok || !VerifyConditionalProjection(loaded.Project, projected.Project, choice, false) {
		t.Fatal("valid group rejected")
	}
	files := slices.Clone(projected.Project.SourceView())
	for i := range files {
		if filepath.Base(files[i].Path) != "b.erb" {
			continue
		}
		files[i].Lines = slices.Clone(files[i].Lines)
		files[i].Lines[0].FunctionScopeCertain = !files[i].Lines[0].FunctionScopeCertain
		altered := projected.Project.WithFrontend(files, nil)
		if VerifyConditionalProjection(loaded.Project, altered, choice, false) {
			t.Fatal("accepted altered unselected metadata")
		}
		return
	}
	t.Fatal("missing unselected source")
}
