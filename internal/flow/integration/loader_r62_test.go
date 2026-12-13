package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestInvalidHeaderPreventsBodyRuntimeProof(t *testing.T) {
	for _, test := range []struct {
		name, header, code string
		valid              bool
	}{
		{"missing close", "@USER_F(ARG", "ERA050", false},
		{"missing subname close", "@USER_F[1", "ERA050", false},
		{"missing default", "@USER_F(ARG=)", "ERA050", false},
		{"default division", "@USER_F(ARG=1/0)", "ERA176", false},
		{"invalid formal", "@USER_F(ARG+1)", "ERA176", false},
		{"default valid", "@USER_F(ARG=0)", "", true},
		{"trailing comma", "@USER_F(ARG,)", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\nCALL USER_F\nRETURN\n" + test.header + "\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if test.code != "" && !hasDiagnostic(result, test.code, 4) {
				t.Fatalf("missing header failure: %+v", result.Diagnostics)
			}
			if hasDiagnostic(result, "ERA146", 8) != test.valid {
				t.Fatalf("unexpected body diagnostic: %+v", result.Diagnostics)
			}
		})
	}
}

func TestInactiveHeaderDoesNotRestoreInvalidFunction(t *testing.T) {
	for _, skipped := range []string{"[SKIPSTART]\n@USER_G\n[SKIPEND]", "[IF FEATURE]\n@USER_G\n[ENDIF]"} {
		source := "@MAIN\nCALL USER_F\nRETURN\n@USER_F(,)\n" + skipped + "\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Defines: map[string]bool{"OTHER": true}})
		if !hasDiagnostic(result, "ERA176", 4) || hasDiagnostic(result, "ERA146", 11) {
			t.Fatalf("%q: %+v", skipped, result.Diagnostics)
		}
	}
}

func TestCharacterDefaultSizeRequiresGameRoot(t *testing.T) {
	for _, tracked := range []bool{false, true} {
		root := t.TempDir()
		game := filepath.Join(root, "Game")
		erb := filepath.Join(game, "ERB")
		csv := filepath.Join(game, "CSV")
		if err := os.MkdirAll(erb, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(csv, 0755); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(csv, "VariableSize.csv"), []byte("CFLAG,10000\n"), 0644)
		index := "6000"
		if tracked {
			index = "USER_I"
		}
		source := "@MAIN\n#DIM USER_I\nDELALLCHARA\nADDVOIDCHARA\nUSER_I=6000\nPRINTV CFLAG:0:" + index + "\nRETURN\n"
		path := filepath.Join(erb, "main.erb")
		mustWriteFile(t, path, []byte(source), 0644)
		for _, target := range []string{root, game, erb, path} {
			result, err := AnalyzeWithOptions(target, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range result.Diagnostics {
				if (d.Code == "ERA137" || d.Code == "ERA138") && strings.Contains(d.Message, "CFLAG") {
					t.Fatalf("tracked=%t target=%s: %+v", tracked, target, result.Diagnostics)
				}
			}
		}
	}
}
