package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedWidthAfterValueMutation(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, initial, field string
			want                 bool
		}{
			{"postinc negative", "-2", "{USER_B++,USER_B++}", true},
			{"postinc zero", "-1", "{USER_B++,USER_B++}", false},
			{"postdec negative", "0", "{USER_B--,USER_B--}", true},
			{"postdec zero", "1", "{USER_B--,USER_B--}", false},
			{"prefix negative", "0", "{--USER_B,--USER_B}", true},
			{"prefix zero", "2", "{--USER_B,--USER_B}", false},
			{"different variables", "-2", "{USER_B++,USER_C++}", true},
			{"earlier failure", "-2", "{1/USER_Z}{USER_B++,USER_B++}", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_B\n#DIM USER_C\n#DIM USER_Z\nUSER_B=" + tc.initial + "\nUSER_C=-1\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM " + tc.field + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA156", 9) != tc.want {
					t.Fatalf("width diagnostic: %v, %+v", err, result.Diagnostics)
				}
				if tc.name == "earlier failure" && !hasDiagnostic(result, "ERA146", 9) {
					t.Fatalf("earlier division: %+v", result.Diagnostics)
				}
			})
		}
	}
}
