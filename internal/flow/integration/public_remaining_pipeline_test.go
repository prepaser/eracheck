package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestInvalidGraphicsSlicesDoNotProveConditions(t *testing.T) {
	source := `@MAIN
#DIM M4,4,5
GCREATE 0,5,5
GCREATE 1,5,5
SPRITECREATE "s",0
IF GDRAWG(0,1,0,0,1,1,0,0,1,1,M4) < 2
PRINTL invalid
ENDIF
IF GDRAWSPRITE(0,"s",0,0,1,1,M4) < 2
PRINTL invalid
ENDIF
`
	result := analyzeSource(t, source, model.Config{})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 6 || diagnostic.Line == 9) {
			t.Fatalf("invalid graphics slice produced ERA200: %#v", result.Diagnostics)
		}
	}
}

func TestSelfComparisonCannotRefineImpossibleBranch(t *testing.T) {
	for _, condition := range []string{"USER_X<USER_X", "USER_X>USER_X", "!(USER_X<=USER_X)", "!(USER_X>=USER_X)", "USER_X!=USER_X"} {
		source := "@MAIN\n#DIM USER_X\nUSER_X=RAND(2)\nIF " + condition + "\nPRINTV 1/USER_X\nENDIF\nRETURN\n"
		result := analyzeSource(t, source, model.Config{})
		assertNoUnexpectedErrors(t, result)
		if hasDiagnostic(result, "ERA146", 5) {
			t.Fatalf("impossible branch %s produced a zero-divisor error: %+v", condition, result.Diagnostics)
		}
	}
	result := analyzeSource(t, "@MAIN\n#DIM USER_X\nUSER_X=RAND(2)\nIF USER_X<1\nPRINTV 1/USER_X\nENDIF\nRETURN\n", model.Config{})
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("reachable zero divisor was missed: %+v", result.Diagnostics)
	}
}

func analyzeBytes(t *testing.T, data []byte, options model.Config) Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), data, 0o600)
	result, err := AnalyzeWithOptions(root, options)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
