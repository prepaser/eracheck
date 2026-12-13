package integration

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestCommandCheckCandidateOrder(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nBAR \"bad\",0,100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	var got []string
	for _, candidate := range result.Candidates {
		if candidate.At.Line == 2 {
			got = append(got, candidate.Code+": "+candidate.Message)
		}
	}
	want := []string{
		"ERA156: BAR argument 1 must be numeric",
		"ERA156: BAR maximum must be positive",
		"ERA156: BAR length must be in 1..99",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates=%v, want %v", got, want)
	}
}
