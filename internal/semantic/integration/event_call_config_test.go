package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestEventCallTargetsHonorRuntimeCompatibility(t *testing.T) {
	root := t.TempDir()
	source := "@EVENTSHOP\nRETURN\n@MAIN\nCALL EVENTSHOP\nTRYCALL EVENTSHOP\nJUMP EVENTSHOP\nTRYJUMP EVENTSHOP\nCALLEVENT MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var lines []int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" {
			lines = append(lines, candidate.At.Line)
		}
	}
	want := []int{4, 5, 6, 7, 8}
	if len(lines) != len(want) {
		t.Fatalf("event call diagnostics = %#v, want lines %#v; all=%#v", lines, want, result.Candidates)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("event call diagnostics = %#v, want lines %#v", lines, want)
		}
	}
}

func TestEventCallCompatibilityAllowsOrdinaryCalls(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Allow CALL on event functions:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@EVENTSHOP\nRETURN\n@MAIN\nCALL EVENTSHOP\nTRYCALL EVENTSHOP\nJUMP EVENTSHOP\nTRYJUMP EVENTSHOP\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" {
			t.Fatalf("compatibility override rejected ordinary event call: %#v", result.Candidates)
		}
	}
}
