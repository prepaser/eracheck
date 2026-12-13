package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataCachedEffectsWithVariableOperands(t *testing.T) {
	for _, tc := range []struct {
		name, expression string
		dynamic          bool
	}{
		{"variable", `GETNUM(USER_A,"key",++USER_X)+USER_Y`, false},
		{"complex mode", `GETNUM(USER_A,"key",1/(++USER_X))`, false},
		{"variable denominator", `GETNUM(USER_A,"key",++USER_X)/USER_Y`, false},
		{"short circuit", `GETNUM(USER_A,"key",++USER_X)&&USER_Y`, false},
		{"shift", `GETNUM(USER_A,"key",++USER_X)<<USER_Y`, false},
		{"selector", `GETNUM(USER_A:(++USER_Y),"key",++USER_X)`, false},
		{"two keys", `GETNUM(USER_A,USER_S,++USER_X)+GETNUM(USER_A,"key",++USER_X)`, true},
	} {
		for _, skip := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, skip), func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Y\n#DIM USER_Z\n#DIMS USER_S\nUSER_X=1\nUSER_Y=1\nUSER_Z=0\nUSER_S '= value\nSKIPDISP %d\nPRINTV %s\nSKIPDISP 0\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", skip, tc.expression)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				wantOne := !tc.dynamic || skip == 1
				if hasDiagnostic(result, "ERA146", 15) != wantOne || hasDiagnostic(result, "ERA146", 18) == wantOne {
					t.Fatalf("incorrect cached or dynamic mode effects: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestMetadataMixedConstructionWithLazyLoad(t *testing.T) {
	for _, skip := range []int{0, 1} {
		for _, order := range []string{
			`GETNUM(USER_A,USER_S,++USER_X)+GETNUM(USER_A,"key",++USER_X)`,
			`GETNUM(USER_A,"key",++USER_X)+GETNUM(USER_A,USER_S,++USER_X)`,
		} {
			t.Run(fmt.Sprintf("%d/%s", skip, order), func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\n#DIMS USER_S\nUSER_X=1\nUSER_Z=0\nUSER_S '= value\nSKIPDISP %d\nPRINTV %s\nSKIPDISP 0\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", skip, order)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 13) != (skip == 1) || !hasDiagnostic(result, "ERA146", 16) || hasDiagnostic(result, "ERA146", 19) != (skip == 0) {
					t.Fatalf("incorrect first or cached construction effects: %+v", result.Diagnostics)
				}
			})
		}
	}
}
