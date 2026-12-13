package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestForwardedReferenceCallInvalidatesAliases(t *testing.T) {
	const source = `@MAIN
#DIM USER_X,2
CALL USER_OUT,USER_X,USER_X
RETURN
@USER_OUT(USER_A,USER_B)
#DIM REF USER_A
#DIM REF USER_B
#DIM USER_R
USER_A:0=1
CALL USER_F,USER_B
IF USER_A:0==0
USER_R=1/0
ENDIF
RETURN
@USER_F(USER_C)
#DIM REF USER_C
USER_C:0=0
RETURN
`
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 12) {
				t.Fatalf("missing reachable division by zero: %+v", result.Diagnostics)
			}
		})
	}
}

func TestAliasedRefPostsDeterministic(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(fmt.Sprintf("fault=%t", fault), func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			guard := 1
			if fault {
				guard = 2
			}
			source := fmt.Sprintf(`@MAIN
#DIM USER_X,2
#DIM USER_R
USER_X:0=9
CALL USER_F,USER_X,USER_X
IF USER_X:0==%d
USER_R=1/0
ENDIF
RETURN
@USER_F(USER_A,USER_B)
#DIM REF USER_A
#DIM REF USER_B
USER_A:0=1
USER_B:0=2
RETURN
`, guard)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for range 12 {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 7); got != fault {
					t.Fatalf("fault=%t, want %t: %+v", got, fault, result.Diagnostics)
				}
			}
		})
	}
}
