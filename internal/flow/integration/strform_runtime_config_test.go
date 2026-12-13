package integration

import (
	"github.com/prepaser/eracheck/internal/frontend"
	model "github.com/prepaser/eracheck/internal/model"

	"os"
	"path/filepath"
	"testing"
)

func TestSTRFORMConditionalDivisionRemainsPossibleAcrossTripleSymbolModes(t *testing.T) {
	for _, test := range []struct {
		name, setting string
		want          model.TriState
	}{
		{name: "default expansion remains unknown", setting: "Do not process triple symbols inside FORM:NO\n", want: model.TriDisabled},
		{name: "ignored symbols", setting: "Do not process triple symbols inside FORM:YES\n", want: model.TriEnabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.setting != "" {
				if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(test.setting), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, testMainFile), []byte("@MAIN\nIF STRFORM(\"***\") == \"***\"\nPRINTV 1 / 0\nENDIF\nRETURN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			settings, err := frontend.LoadRuntimeConfig(root, testEngineEM)
			if err != nil || settings.SystemIgnoreTripleSymbol != test.want {
				t.Fatalf("triple-symbol setting = %v, want %v: %v", settings.SystemIgnoreTripleSymbol, test.want, err)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 3) {
				t.Fatalf("possible division was omitted: %+v", result.Diagnostics)
			}
		})
	}
}
