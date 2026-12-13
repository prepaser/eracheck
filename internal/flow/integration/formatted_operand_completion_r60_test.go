package integration

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedPrintOperandCompletion(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, prefix string
			want         []string
		}{
			{"numeric field", `STRLENS(@"{USER_N}")`, []string{"ERA146"}},
			{"constant field", `STRLENS(@"{1}")`, []string{"ERA146"}},
			{"string field", `STRLENS(@"%USER_S%")`, []string{"ERA146"}},
			{"safe strform", `STRLENS(STRFORM(@"%USER_S%"))`, []string{"ERA146"}},
			{"first bit failure", `STRLENS(@"{GETBIT(USER_N,USER_B)}")`, []string{"ERA178"}},
			{"earlier mutation", `STRLENS(@"{++USER_Z}")`, nil},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n#DIM USER_B\n#DIM USER_Z\n#DIMS USER_S\nUSER_N=1\nUSER_B=64\nUSER_Z=0\nUSER_S '= \"safe\"\nSKIPDISP 0\nPRINTV " + tc.prefix + ",1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var actual []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 11 {
						actual = append(actual, diagnostic.Code)
					}
				}
				if !reflect.DeepEqual(actual, tc.want) {
					t.Fatalf("diagnostics = %v, want %v: %+v", actual, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedPrintOperandMutationCompletion(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, initial, increment string
			want                     bool
		}{
			{"reached zero", "1", "--", true},
			{"safe nonzero", "0", "++", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_N=1\nUSER_Z=" + tc.initial + "\nSKIPDISP 0\nPRINTV STRLENS(@\"{USER_N}\"),STRLENS(@\"{" + tc.increment + "USER_Z}\"),1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 7) != tc.want {
					t.Fatalf("division diagnostic want %v: %v, %+v", tc.want, err, result.Diagnostics)
				}
			})
		}
	}
}
