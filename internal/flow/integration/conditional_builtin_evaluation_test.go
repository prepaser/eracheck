package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestConditionalBuiltinEvaluationSkipsUnreachedArguments(t *testing.T) {
	cases := []struct {
		name   string
		source string
		want   bool
	}{
		{"empty EncodeToUni", "LOCAL = ENCODETOUNI(\"\", 1 / USER_D)", false},
		{"nonempty EncodeToUni", "LOCAL = ENCODETOUNI(\"x\", 1 / USER_D)", true},
		{"integer Allsames mismatch", "LOCAL = ALLSAMES(1, 2, 1 / USER_D)", false},
		{"integer Allsames match", "LOCAL = ALLSAMES(1, 1, 1 / USER_D)", true},
		{"string Allsames mismatch", "LOCAL = ALLSAMES(\"x\", \"y\", TOSTR(1 / USER_D))", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_D\nUSER_D = 0\n" + test.source + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "medium"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 4); got != test.want {
					t.Fatalf("%s: ERA146 = %v, want %v: %+v", engine, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}
