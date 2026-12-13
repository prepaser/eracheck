package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGlobalFormalBinding(t *testing.T) {
	for _, tc := range []struct {
		name, formal, declaration, body, actual string
		wantZero, wantUnchanged                 bool
	}{
		{"builtin", "COUNT", "", "", "0", true, false},
		{"global", "USER_G", "", "", "0", true, false},
		{"body write", "COUNT", "", "COUNT=0\n", "1", true, false},
		{"body override", "COUNT", "", "COUNT=1\n", "0", false, false},
		{"private", "USER_P", "#DIM USER_P\n", "", "0", false, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, root+"/global.erh", []byte("#DIM USER_G\n"), 0o600)
				variable := tc.formal
				if tc.wantUnchanged {
					variable = "USER_G"
				}
				source := fmt.Sprintf("@MAIN\n%s=9\nCALL USER_F,%s\nIF %s==9\nPRINTL unchanged\nENDIF\nPRINTV 1/%s\nRETURN\n@USER_F(%s)\n%s%sRETURN\n", variable, tc.actual, variable, variable, tc.formal, tc.declaration, tc.body)
				mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				zero, unchanged := false, false
				for _, d := range result.Diagnostics {
					zero = zero || d.Code == "ERA146" && d.Line == 7
					unchanged = unchanged || d.Code == "ERA200" && d.Line == 4 && strings.Contains(d.Message, "provably true")
				}
				if zero != tc.wantZero || unchanged != tc.wantUnchanged {
					t.Fatalf("zero=%v unchanged=%v; diagnostics: %+v", zero, unchanged, result.Diagnostics)
				}
			})
		}
	}
}
