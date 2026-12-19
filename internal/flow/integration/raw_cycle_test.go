package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawFormattedRecursion(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		want            bool
	}{
		{"literal", "LOCALS = USER_F()", false},
		{"field", "LOCALS = {USER_F()}", true},
		{"inactive", `LOCALS = \@0?{USER_F()}#ok\@`, false},
		{"active", `LOCALS = \@1?{USER_F()}#ok\@`, true},
		{"unknown", `LOCALS = \@RAND:2?{USER_F()}#ok\@`, true},
		{"nested skipped", "LOCALS = {0 && STRLENS(@\"{USER_F()}\")}", false},
		{"nested", `LOCALS = {STRLENS(TOSTR(USER_F()))}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nPRINTV USER_F()\nRETURN\n@USER_F\n#FUNCTION\n" + tc.statement + "\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, "ERA205", 4) != tc.want {
				t.Fatalf("recursion = %t, want %t: %v, %+v", hasDiagnostic(result, "ERA205", 4), tc.want, err, result.Diagnostics)
			}
		})
	}
}
