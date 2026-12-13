package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func analyzeScopeFixture(t *testing.T, name, source string) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(loaded.Project, model.Config{Engine: "emuera-em", Defines: map[string]bool{}})
}

func scopeHasCandidate(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}

func TestBuiltinIntegerConstantsAreValidFunctionDefaults(t *testing.T) {
	result := analyzeScopeFixture(t, "main.erb", "@F(ARG=__INT_MAX__)\nRETURN\n@G(ARG=__INT_MIN__)\nRETURN\n")
	if scopeHasCandidate(result, "ERA176") {
		t.Fatalf("builtin integer constants were rejected: %#v", result.Candidates)
	}
}

func TestLoadReductionChecksUnselectedArithmeticBranches(t *testing.T) {
	tests := []struct {
		name, source string
	}{
		{"default", "@F(ARG=(1?1#(1/0)))\nRETURN\n"},
		{"subname", "@MAIN[(1?1#(1/0))]\nRETURN\n"},
		{"local initializer", "@MAIN\n#DIM VALUE,1=(1?1#(1/0))\nRETURN\n"},
		{"local size", "@MAIN\n#LOCALSIZE (1?1#(1/0))\nRETURN\n"},
		{"global initializer", "#DIM CONST VALUE=(1?1#(1/0))\n"},
		{"global size", "#DIM VALUE,(1?1#(1/0))\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name := "main.erb"
			if test.name == "global initializer" || test.name == "global size" {
				name = "main.erh"
			}
			result := analyzeScopeFixture(t, name, test.source)
			if !scopeHasCandidate(result, "ERA170") && !scopeHasCandidate(result, "ERA151") && !scopeHasCandidate(result, "ERA176") {
				t.Fatalf("missing load-time arithmetic diagnostic: %#v", result.Candidates)
			}
		})
	}
}

func TestRejectsInvalidGlobalAndFunctionIdentifiers(t *testing.T) {
	result := analyzeScopeFixture(t, "main.erh", "#DIM 123\n#DIM A.B\n")
	if count := scopeCountCandidate(result, "ERA170"); count != 2 {
		t.Fatalf("invalid globals produced %d ERA170 diagnostics: %#v", count, result.Candidates)
	}
	result = analyzeScopeFixture(t, "main.erb", "@A.B\nRETURN\n")
	if !scopeHasCandidate(result, "ERA050") {
		t.Fatalf("invalid function name was accepted: %#v", result.Candidates)
	}
}

func TestRejectsDuplicateAndReservedGlobalNames(t *testing.T) {
	result := analyzeScopeFixture(t, "main.erh", "#DIM VALUE\n#DIM VALUE\n#DIM RAND\n#DIM PRINTL\n#DIM ABS\n#DIM ARG\n")
	if !scopeHasCandidate(result, "ERA130") {
		t.Fatalf("duplicate global was accepted: %#v", result.Candidates)
	}
	if count := scopeCountCandidate(result, "ERA170"); count != 4 {
		t.Fatalf("reserved globals produced %d ERA170 diagnostics: %#v", count, result.Candidates)
	}
}

func TestExactGlobalNamesDoNotFoldIntoReservedNames(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erh"), []byte("\ufeff#DIM rand\n#DIM a\n#DIM XS\n#DIM Xſ\n#DIM A\n#DIM SHOW_STATUS\n#DIM EVENTFIRST\n#DIM _\n#DIM STATIC\n#DIM static\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", Defines: map[string]bool{}})
	if count := scopeCountCandidate(result, "ERA170"); count != 3 {
		t.Fatalf("exact global names produced %d reserved diagnostics: %#v", count, result.Candidates)
	}
	if scopeHasCandidate(result, "ERA130") {
		t.Fatalf("ordinal-distinct exact globals were merged: %#v", result.Candidates)
	}
}

func scopeCountCandidate(result model.SemanticResult, code string) int {
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			count++
		}
	}
	return count
}
