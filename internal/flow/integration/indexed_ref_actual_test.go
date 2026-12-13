package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIndexedRefActualUsesWholeArray(t *testing.T) {
	for _, test := range []struct {
		name, dimensions, actual, element, declaration, write string
	}{
		{"rank one bare", "2", "1", "0", "0", "USER_A"},
		{"rank one element", "2", "1", "0", "0", "USER_A:0"},
		{"rank two", "2,2", "1:1", "0:1", "0,0", "USER_A:0:1"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, fault := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/fault=%t", test.name, engine, fault), func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
					initial, post := 0, 1
					if fault {
						initial, post = 1, 0
					}
					source := fmt.Sprintf("@MAIN\n#DIM USER_X,%s\n#DIM USER_R\nUSER_X:%s=%d\nCALL USER_F,USER_X:%s\nUSER_R=1/USER_X:%s\nRETURN\n@USER_F(USER_A)\n#DIM REF USER_A,%s\n%s=%d\nRETURN\n", test.dimensions, test.element, initial, test.actual, test.element, test.declaration, test.write, post)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					if got := hasDiagnostic(result, "ERA146", 6); got != fault {
						t.Fatalf("fault=%t, want %t: %+v", got, fault, result.Diagnostics)
					}
				})
			}
		}
	}
}
