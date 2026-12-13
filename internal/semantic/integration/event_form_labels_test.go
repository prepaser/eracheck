package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestDynamicLabelPrefixUsesFunctionBody(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sources   map[string]string
		issueLine int
	}{
		{name: "same event", sources: map[string]string{"main.erb": "@EVENTTRAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n@EVENTTRAIN\n$TARGET_1\nRETURN\n"}, issueLine: 3},
		{name: "same event separate file", sources: map[string]string{"first.erb": "@EVENTTRAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n", "second.erb": "@EVENTTRAIN\n$TARGET_1\nRETURN\n"}, issueLine: 3},
		{name: "own label", sources: map[string]string{"main.erb": "@EVENTTRAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n$TARGET_1\nRETURN\n@EVENTTRAIN\nRETURN\n"}},
		{name: "conditional own label", sources: map[string]string{"main.erb": "@EVENTTRAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n$TARGET_1\n[ENDIF]\nRETURN\n@EVENTTRAIN\nRETURN\n"}},
		{name: "conditional ownership", sources: map[string]string{"main.erb": "@EVENTTRAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET_1\nRETURN\n"}},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				for name, text := range tc.sources {
					if err := os.WriteFile(filepath.Join(root, name), []byte("\ufeff"+text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				result := semantic.Analyze(loaded.Project, model.Config{Engine: engine, World: "closed"})
				var lines []int
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA204" {
						lines = append(lines, candidate.At.Line)
					}
				}
				if tc.issueLine == 0 && len(lines) != 0 || tc.issueLine != 0 && (len(lines) != 1 || lines[0] != tc.issueLine) {
					t.Fatalf("ERA204 lines = %v; candidates = %+v", lines, result.Candidates)
				}
			})
		}
	}
}
