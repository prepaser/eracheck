package analysis

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestHeaderMethodValueContracts(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, test := range []struct {
			name, parameter, value string
			invalid                bool
		}{
			{"bit outside", "ARG", "GETBIT(1,64)", true},
			{"bit boundary", "ARG", "GETBIT(1,63)", false},
			{"unicode outside", "ARGS", "UNICODE(65536)", true},
			{"unicode boundary", "ARGS", "UNICODE(65535)", false},
			{"missing name", "ARGS", "CSVNAME(999999)", true},
			{"existing name", "ARGS", "CSVNAME(0)", false},
			{"missing base", "ARG", "CSVBASE(999999,0)", true},
			{"existing base", "ARG", "CSVBASE(0,0)", false},
			{"private constant bit", "ARG", "GETBIT(1,USER_INDEX)", true},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				writeTemplateFile(t, filepath.Join(root, "CSV", "Chara0.csv"), "NO,0\nNAME,Known\n")
				writeTemplateFile(t, filepath.Join(root, semanticTestFile), "@F("+test.parameter+"="+test.value+")\n#DIM CONST USER_INDEX=64\nRETURN\n@MAIN\nRETURN\n")
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				result := Analyze(loaded.Project, model.Config{Engine: engine, AnalysisLevel: model.AnalysisLevelFull})
				found := false
				for _, candidate := range result.Candidates {
					found = found || candidate.Code == "ERA176"
				}
				if found != test.invalid {
					t.Fatalf("header diagnostics = %#v", result.Candidates)
				}
			})
		}
	}
}

func TestFormalConstantArrayUsesVariableCasePolicy(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, name := range []string{"itemprice", "ITEMPRICE"} {
			t.Run(engine+"/"+name, func(t *testing.T) {
				root := t.TempDir()
				writeTemplateFile(t, filepath.Join(root, "emuera.config"), "IgnoreCase:NO\nIgnore case:NO\n")
				writeTemplateFile(t, filepath.Join(root, semanticTestFile), "@F(ARG:("+name+":0))\nRETURN\n@MAIN\nRETURN\n")
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				result := Analyze(loaded.Project, model.Config{Engine: engine, AnalysisLevel: model.AnalysisLevelLight})
				found := false
				for _, candidate := range result.Candidates {
					found = found || candidate.Code == "ERA176"
				}
				if found != (name == "itemprice") {
					t.Fatalf("formal diagnostics = %#v", result.Candidates)
				}
			})
		}
	}
}
