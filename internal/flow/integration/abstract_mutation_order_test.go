package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDivisionMutationDoesNotCertifySnapshotCondition(t *testing.T) {
	for _, test := range []struct {
		condition string
		initial   int
		truth     string
	}{
		{"USER_X / USER_X++ == 2", 1, "true"},
		{"USER_X / USER_X++ == 1", 1, "false"},
		{"USER_X % USER_X++ == 1", 2, "true"},
		{"USER_X % USER_X++ == 0", 2, "false"},
		{"USER_X / ++USER_X == 1", 1, "true"},
		{"USER_X / 1 == 1", 1, "true"},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(engine+"/"+test.condition, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_X\nUSER_X = %d\nIF %s\nPRINTL branch\nENDIF\nRETURN\n", test.initial, test.condition)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code != "ERA200" {
						continue
					}
					found = true
					if diagnostic.Message != "condition is provably "+test.truth+" from abstract data flow" {
						t.Fatalf("incorrect condition proof: %+v", diagnostic)
					}
				}
				if test.condition == "USER_X / 1 == 1" && !found {
					t.Fatal("pure division lost its condition proof")
				}
			})
		}
	}
}
