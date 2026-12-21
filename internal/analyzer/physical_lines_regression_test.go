package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConditionalProjectionPhysicalLines(t *testing.T) {
	const source = "@MAIN\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG]\nUSER_Z=0\n[ENDIF]\n[IF FLAG]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
	for _, ending := range []string{"\n", "\r\n", "\r", "mixed"} {
		for _, continuation := range []bool{false, true} {
			text := source
			if continuation {
				text = strings.Replace(text, "PRINTV 1/USER_Z", "{\nPRINTV 1/\nUSER_Z\n}", 1)
			}
			if ending == "mixed" {
				rows := strings.SplitAfter(text, "\n")
				var mixed strings.Builder
				for i, row := range rows {
					if strings.HasSuffix(row, "\n") {
						row = strings.TrimSuffix(row, "\n") + []string{"\n", "\r\n", "\r"}[i%3]
					}
					mixed.WriteString(row)
				}
				text = mixed.String()
			} else {
				text = strings.ReplaceAll(text, "\n", ending)
			}
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 12
			}
			if !found {
				t.Fatalf("ending %q continuation %v: %+v", ending, continuation, result.Diagnostics)
			}
		}
	}
}
