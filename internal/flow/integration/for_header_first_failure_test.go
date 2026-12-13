package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestForHeaderFirstFailure(t *testing.T) {
	cases := []struct {
		name, header, body, want string
		line                     int
	}{
		{"construction start", "FOR USER_A:4,1/0,1", "", "ERA138", 9},
		{"negative construction target", "FOR USER_A:-1,1/0,1", "", "ERA138", 9},
		{"construction end", "FOR USER_A:4,0,1/0", "", "ERA138", 9},
		{"construction step", "FOR USER_A:4,0,1,1/0", "", "ERA138", 9},
		{"valid construction start", "FOR USER_A:0,1/0,1", "", "ERA146", 9},
		{"tracked index and construction start", "FOR USER_A:USER_I,1/0,1", "", "ERA146", 9},
		{"tracked index and first entry", "FOR USER_A:USER_I,1/USER_Z,1", "", "ERA146", 9},
		{"tracked index and break", "FOR USER_A:USER_I,1/USER_Z,1", "BREAK\n", "ERA146", 9},
		{"first entry", "FOR USER_A:0,1/USER_Z,1", "", "ERA146", 9},
		{"break", "FOR USER_A:0,1/USER_Z,1", "BREAK\n", "ERA146", 9},
		{"safe entry", "FOR USER_A:0,1,2", "", "ERA146", 12},
	}
	for _, tc := range cases {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				dir := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,4\n#DIM USER_Z\n#DIM USER_I\nSKIPDISP 0\nUSER_Z=0\nUSER_I=4\nPRINTL before\n%s\n%sNEXT\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n", tc.header, tc.body)
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code != "ERA138" && diagnostic.Code != "ERA146" {
						continue
					}
					if diagnostic.Code != tc.want || diagnostic.Line != tc.line || found {
						t.Fatalf("unexpected diagnostic: %+v", result.Diagnostics)
					}
					found = true
				}
				if !found {
					t.Fatalf("missing %s at %d: %+v", tc.want, tc.line, result.Diagnostics)
				}
			})
		}
	}
}
