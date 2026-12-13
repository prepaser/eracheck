package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestConditionalLabelResolution(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
		defines            map[string]bool
		want               bool
	}{
		{"possible goto", "@MAIN\n[IF FEATURE]\n$TARGET\n[ENDIF]\nGOTO TARGET\nRETURN\n", "ERA101", nil, false},
		{"enabled goto", "@MAIN\n[IF FEATURE]\n$TARGET\n[ENDIF]\nGOTO TARGET\nRETURN\n", "ERA101", map[string]bool{"FEATURE": true}, false},
		{"disabled goto", "@MAIN\n[IF FEATURE]\n$TARGET\n[ENDIF]\nGOTO TARGET\nRETURN\n", "ERA101", map[string]bool{"OTHER": true}, true},
		{"both branches", "@MAIN\n[IF FEATURE]\n$TARGET\n[ELSE]\n$TARGET\n[ENDIF]\nGOTO TARGET\nRETURN\n", "ERA101", nil, false},
		{"optional", "@MAIN\nTRYGOTO TARGET\nRETURN\n[IF FEATURE]\n$TARGET\nRETURN\n[ENDIF]\n", "ERA206", nil, false},
		{"unrelated target", "@MAIN\n[IF FEATURE]\n$TARGET\n[ENDIF]\nGOTO MISSING\nRETURN\n", "ERA101", nil, true},
		{"other body", "@MAIN\nGOTO TARGET\nRETURN\n@OTHER\n[IF FEATURE]\n$TARGET\n[ENDIF]\nRETURN\n", "ERA101", nil, true},
		{"possible prefix", "@MAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n$TARGET_1\nRETURN\n[ENDIF]\n", "ERA204", nil, false},
		{"missing prefix", "@MAIN\nTRYGOTOLIST\nFUNC MISSING_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n$TARGET_1\nRETURN\n[ENDIF]\n", "ERA204", nil, true},
		{"disabled prefix", "@MAIN\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n$TARGET_1\nRETURN\n[ENDIF]\n", "ERA204", map[string]bool{"OTHER": true}, true},
		{"uncertain owner goto", "@MAIN\nGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA101", nil, false},
		{"enabled owner goto", "@MAIN\nGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA101", map[string]bool{"FEATURE": true}, true},
		{"disabled owner goto", "@MAIN\nGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA101", map[string]bool{"OTHER": true}, false},
		{"uncertain owner optional", "@MAIN\nTRYGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA206", nil, false},
		{"enabled owner optional", "@MAIN\nTRYGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA206", map[string]bool{"FEATURE": true}, true},
		{"disabled owner optional", "@MAIN\nTRYGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA206", map[string]bool{"OTHER": true}, false},
		{"uncertain owner prefix", "@MAIN(ARG)\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET_1\nRETURN\n", "ERA204", nil, false},
		{"enabled owner prefix", "@MAIN(ARG)\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET_1\nRETURN\n", "ERA204", map[string]bool{"FEATURE": true}, true},
		{"disabled owner prefix", "@MAIN(ARG)\nTRYGOTOLIST\nFUNC TARGET_{ARG}\nENDFUNC\nRETURN\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET_1\nRETURN\n", "ERA204", map[string]bool{"OTHER": true}, false},
		{"conditional label after uncertain owner", "@MAIN\nGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n[IF SECOND]\n$TARGET\n[ENDIF]\nRETURN\n", "ERA101", nil, false},
		{"uncertain owner missing", "@MAIN\nGOTO MISSING\n[IF FEATURE]\n@OTHER\n[ENDIF]\n$TARGET\nRETURN\n", "ERA101", nil, true},
		{"unconditional boundary", "@MAIN\nGOTO TARGET\n[IF FEATURE]\n@OTHER\n[ENDIF]\n@NEXT\n$TARGET\nRETURN\n", "ERA101", nil, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(test.source), 0o600); err != nil {
					t.Fatal(err)
				}
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine, Defines: test.defines})
				if err != nil {
					t.Fatal(err)
				}
				result := semantic.Analyze(loaded.Project, model.Config{Engine: engine, World: "closed", Defines: test.defines})
				found := false
				for _, candidate := range result.Candidates {
					found = found || candidate.Code == test.code
				}
				if found != test.want {
					t.Fatalf("%s = %v, want %v: %#v", test.code, found, test.want, result.Candidates)
				}
			})
		}
	}
}
