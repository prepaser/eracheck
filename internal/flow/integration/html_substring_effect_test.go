package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestHTMLSubstringInvalidatesResultsOnEvaluatedPaths(t *testing.T) {
	for _, test := range []struct {
		name, operation, helper string
		wantDead                bool
	}{
		{name: "control", operation: `LOCAL = 0`, wantDead: true},
		{name: "read only", operation: `PRINTSL HTML_ESCAPE("new")`, wantDead: true},
		{name: "direct", operation: `PRINTSL HTML_SUBSTRING("new", 2)`},
		{name: "method", operation: `PRINTSL SPLIT()`, helper: "@SPLIT\n#FUNCTIONS\nRETURNF HTML_SUBSTRING(\"new\", 2)\n"},
		{name: "command", operation: `CALL SPLIT`, helper: "@SPLIT\nPRINTSL HTML_SUBSTRING(\"new\", 2)\nRETURN\n"},
		{name: "skipped block", operation: "IF 0\nPRINTSL HTML_SUBSTRING(\"new\", 2)\nENDIF", wantDead: true},
		{name: "skipped expression conservative", operation: `LOCAL = 0 && (HTML_SUBSTRING("new", 2) == "new")`},
		{name: "unknown", operation: `LOCAL = FLAG:0 && (HTML_SUBSTRING("new", 2) == "new")`},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nRESULTS '= \"old\"\n" + test.operation + "\nIF RESULTS == \"old\"\nPRINTL yes\nELSE\nPRINTL no\nENDIF\nRETURN\n" + test.helper
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if result.Errors != 0 {
				t.Fatalf("invalid fixture: %+v", result.Diagnostics)
			}
			dead := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 4+strings.Count(test.operation, "\n") {
					dead = true
				}
			}
			if dead != test.wantDead {
				t.Fatalf("proven condition=%v, want %v: %+v", dead, test.wantDead, result.Diagnostics)
			}
		})
	}
}
