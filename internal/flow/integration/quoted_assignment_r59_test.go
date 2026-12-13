package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestStringAssignmentFormattedExpressions(t *testing.T) {
	for _, test := range []struct {
		name, statement string
		want            bool
	}{
		{"plain", `USER_S '= "{1/0}"`, false},
		{"plain concatenation", `USER_S '= "a"+"{1/0}"`, false},
		{"plain escaped form", `USER_S '= "\\@1?{1/0}#x\\@"`, false},
		{"quoted form", `USER_S '= @"{1/0}"`, true},
		{"quoted form concatenation", `USER_S '= "a"+@"{1/0}"`, true},
		{"plain before quoted form", `USER_S '= "{1/0}"+@"{1}"`, false},
		{"raw form", `USER_S = {1/0}`, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, level := range []string{"light", "medium", "full"} {
				t.Run(test.name+"/"+engine+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n#DIMS USER_S\n" + test.statement + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if err != nil || hasDiagnostic(result, "ERA146", 3) != test.want {
						t.Fatalf("division diagnostic: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}
