package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestArrayMSortSequentialDivision(t *testing.T) {
	for _, tc := range []struct {
		name, decl, list, expr string
		want                   bool
	}{
		{"zero", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,1)`, true},
		{"safe", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/USER_X),USER_NAMES,++USER_X,1)`, false},
		{"zero length", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,0)`, false},
		{"numeric list", "#DIM USER_X", "#DIM USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,1)`, false},
		{"missing list", "#DIM USER_X", "", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,1)`, false},
		{"negative length", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,-1)`, true},
		{"first string constant", "#DIM USER_X\n#DIMS CONST USER_A=\"hello\"", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A,USER_NAMES,1/USER_X,++USER_X)`, true},
		{"first string rank two", "#DIM USER_X\n#DIMS USER_A,1,1", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A,USER_NAMES,1/USER_X,++USER_X)`, true},
		{"first numeric selector", "#DIM USER_X\n#DIM USER_A,1", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A:0,USER_NAMES,1/USER_X,++USER_X)`, true},
		{"first invalid selector", "#DIM USER_X\n#DIM USER_A,1", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A:1,USER_NAMES,1/USER_X,++USER_X)`, false},
		{"second selector", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES:0,++USER_X,1)`, true},
		{"second invalid selector", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES:1,++USER_X,1)`, false},
		{"first reference const", "#DIM USER_X\n#DIM CONST USER_A=1", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A,USER_NAMES,1/USER_X,++USER_X)`, false},
		{"first reference mutable", "#DIM USER_X\n#DIM USER_A,1", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(USER_A,USER_NAMES,1/USER_X,++USER_X)`, true},
		{"first option before name", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,1/USER_X,++USER_X)`, true},
		{"first option before postfix", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,1/USER_X,USER_X++)`, true},
		{"first option", "#DIM USER_X", "#DIMS USER_NAMES,1", `ARRAYMSORTEX("USER_A",USER_NAMES,1/USER_X,++USER_X)`, true},
		{"constant", "#DIM CONST USER_X = 0", "#DIMS USER_NAMES,1", `ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,1)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := fmt.Sprintf("@MAIN\n%s\n%s\nUSER_X=0\nPRINTV %s\nRETURN\n", tc.decl, tc.list, tc.expr)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range result.Diagnostics {
				found = found || d.Code == "ERA146"
			}
			if found != tc.want {
				t.Fatalf("ERA146=%v: %+v", found, result.Diagnostics)
			}
		})
	}
}
