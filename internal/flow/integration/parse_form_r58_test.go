package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNestedParseFailuresUseTheirOwnPositions(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, tc := range []struct {
			expression, want string
			avoid            []string
		}{
			{`(1+"a")+ABS("x")`, "invalid operator", []string{"ABS"}},
			{`ABS("x")+(1+"a")`, "ABS", []string{"invalid operator"}},
			{`USER_A:0:0+(1+"a")`, "dimension", []string{"invalid operator"}},
			{`1/0+(1+"x"?0#ABS("y"))`, "invalid operator", []string{"ABS", "ERA146"}},
		} {
			t.Run(engine+"/"+tc.expression, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_A,3\nPRINTV " + tc.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range result.Diagnostics {
					found = found || strings.Contains(d.Message, tc.want)
					for _, avoided := range tc.avoid {
						if d.Code == avoided || strings.Contains(d.Message, avoided) {
							t.Fatalf("unreached parse error: %+v", result.Diagnostics)
						}
					}
				}
				if !found {
					t.Fatalf("missing first error %q: %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestRawFormattedOperatorParsePrecedesReduction(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, statement := range []string{
			`PRINTFORM {1+"a"}`,
			`PRINTFORM {1,1+"a"}`,
			`PRINTFORM {1/0}{1+"a"}`,
			`PRINTFORM \@0?{1+"a"}#ok\@`,
			`USER_S = {1+"a"}`,
		} {
			t.Run(engine+"/"+statement, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIMS USER_S\n" + statement + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range result.Diagnostics {
					if d.Line == 3 && d.Code == "ERA159" && strings.Contains(d.Message, "invalid operator") {
						found = true
					}
					if d.Line == 3 && d.Code == "ERA146" {
						t.Fatalf("reduction reported after parse failure: %+v", result.Diagnostics)
					}
				}
				if !found {
					t.Fatalf("missing operator parse error: %+v", result.Diagnostics)
				}
			})
		}
	}
}
