package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestSaveVarUsesNativeGlobalEligibility(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "globals.erh"), []byte(`#DIM SAVEDATA USER_SAVE, 2
#DIM GLOBAL USER_GLOBAL, 2
#DIM USER_NORMAL, 2
#DIM CONST USER_CONST = 1
#DIM CHARADATA USER_CHAR, 2
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(`@MAIN
#DIM USER_LOCAL
SAVEVAR "x", "desc", USER_SAVE
SAVEVAR "x", "desc", USER_GLOBAL
SAVEVAR "x", "desc", USER_NORMAL
SAVEVAR "x", "desc", DAY
SAVEVAR "x", "desc", GLOBAL
SAVEVAR "x", "desc", USER_NORMAL, USER_NORMAL
SAVEVAR "x", "desc", USER_CONST
SAVEVAR "x", "desc", USER_CHAR
SAVEVAR "x", "desc", CHARANUM
SAVEVAR "x", "desc", USER_LOCAL
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, line := range []int{3, 4, 5, 6, 7} {
		if !hasCandidateAtLine(result.Candidates, "ERA213", line) {
			t.Fatalf("missing SAVEVAR ERA213 at line %d: %#v", line, result.Candidates)
		}
	}
	if !hasCandidateAtLine(result.Candidates, "ERA187", 8) {
		t.Fatalf("missing duplicate SAVEVAR diagnostic: %#v", result.Candidates)
	}
	for _, line := range []int{8, 9, 10, 11, 12} {
		if hasCandidateAtLine(result.Candidates, "ERA213", line) {
			t.Fatalf("invalid SAVEVAR target received ERA213 at line %d: %#v", line, result.Candidates)
		}
	}
	for _, line := range []int{9, 10, 11, 12} {
		if !hasCandidateAtLine(result.Candidates, "ERA156", line) {
			t.Fatalf("missing invalid SAVEVAR diagnostic at line %d: %#v", line, result.Candidates)
		}
	}
	globals := map[string]model.GlobalSymbol{}
	for _, global := range result.Globals {
		globals[global.Name] = global
	}
	if !globals["USER_SAVE"].SaveData || globals["USER_GLOBAL"].SaveData || globals["USER_NORMAL"].SaveData {
		t.Fatalf("global save flags = %#v", globals)
	}
}

func hasCandidateAtLine(candidates []model.DiagnosticCandidate, code string, line int) bool {
	for _, candidate := range candidates {
		if candidate.Code == code && candidate.At.Line == line {
			return true
		}
	}
	return false
}
