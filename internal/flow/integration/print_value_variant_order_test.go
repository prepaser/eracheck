package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPrintValueVariantsHonorFirstFailure(t *testing.T) {
	for _, command := range []string{"PRINTV", "PRINTVL", "PRINTVW", "PRINTVK", "PRINTVD", "PRINTSINGLEV", "PRINTSINGLEVK"} {
		for _, tc := range []struct {
			operands string
			want     string
		}{
			{"1/USER_Z,USER_A:USER_N", "ERA146"},
			{"USER_A:USER_N,1/USER_Z", "ERA138"},
			{"SQRT(-1),USER_A:USER_N", "ERA178"},
			{"USER_A:USER_N,GETBIT(USER_Z,64)", "ERA138"},
			{"GETBIT(USER_Z,64),USER_A:USER_N", "ERA178"},
		} {
			t.Run(command+"/"+tc.want, func(t *testing.T) {
				dir := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_A,3\n#DIM USER_N\nUSER_Z=0\nUSER_N=99\n%s %s\nRETURN\n", command, tc.operands)
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range result.Diagnostics {
					if d.Line != 7 || (d.Code != "ERA146" && d.Code != "ERA138" && d.Code != "ERA178") {
						continue
					}
					if d.Code != tc.want {
						t.Fatalf("unexpected %s; diagnostics: %+v", d.Code, result.Diagnostics)
					}
					found = true
				}
				if !found {
					t.Fatalf("missing %s; diagnostics: %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}
