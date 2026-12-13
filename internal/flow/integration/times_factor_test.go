package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTimesFactorIsRawSource(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, level := range []string{"light", "full"} {
			t.Run(engine+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				source := "@SYSTEM_TITLE\n#DIM USER_X\n#DIM USER_A,2\nUSER_X=0\nTIMES USER_A,2/0\nTIMES USER_A,2/USER_X\nTIMES USER_A,2,1/0\nTIMES USER_A,2+UNKNOWN()\nTIMES USER_A:(1/0),2\nTIMES USER_A:(1/USER_X),2\nQUIT\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA100" || diagnostic.Code == "ERA146" && diagnostic.Line < 9 {
						t.Errorf("raw factor was evaluated: %+v", diagnostic)
					}
					if diagnostic.Code == "ERA186" && diagnostic.Line >= 5 && diagnostic.Line <= 8 && diagnostic.Message != "TIMES ignores source after its numeric factor" {
						t.Errorf("numeric prefix was discarded: %+v", diagnostic)
					}
				}
				if !hasDiagnostic(result, "ERA146", 9) || level == "full" && !hasDiagnostic(result, "ERA146", 10) {
					t.Fatalf("target divisor was suppressed: %+v", result.Diagnostics)
				}
			})
		}
	}
}
