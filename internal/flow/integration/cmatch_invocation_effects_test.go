package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCMATCHTargetCallRespectsRange(t *testing.T) {
	for _, test := range []struct {
		name, start string
	}{
		{"invalid", "1"},
		{"valid", "0"},
		{"unknown", "ARG"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n#DIM USER_X\n"), 0o600)
			source := fmt.Sprintf(`@MAIN(ARG)
#DIM USER_N
DELALLCHARA
ADDVOIDCHARA
USER_X=0
USER_N=CMATCH(USER_A,MUTATE(),%s,1)
IF USER_X==1
PRINTL value
ENDIF
PRINTV 1/(USER_X-1)
RETURN
@MUTATE
#FUNCTION
USER_X=1
RETURNF 0
`, test.start)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146", "ERA178")
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 7 {
					if test.name == "invalid" && strings.Contains(diagnostic.Message, "provably true") ||
						test.name != "invalid" && strings.Contains(diagnostic.Message, "provably false") {
						t.Fatalf("incorrect callback condition: %#v", result.Diagnostics)
					}
				}
				if test.name != "valid" && diagnostic.Code == "ERA146" && diagnostic.Line == 10 {
					t.Fatalf("guarded callback was treated as mandatory: %#v", result.Diagnostics)
				}
			}
		})
	}
}

func TestCMATCHRangeCallStillEvaluates(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n#DIM USER_X\n"), 0o600)
	source := `@MAIN
#DIM USER_N
DELALLCHARA
ADDVOIDCHARA
USER_X=0
USER_N=CMATCH(USER_A,0,MUTATE(),1)
PRINTV 1/(USER_X-1)
RETURN
@MUTATE
#FUNCTION
USER_X=1
RETURNF 0
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("range callback did not update state: %#v", result.Diagnostics)
	}
}

func TestCMATCHTargetIncrementIsGuarded(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n#DIM USER_X\n"), 0o600)
	source := `@MAIN
#DIM USER_N
DELALLCHARA
ADDVOIDCHARA
USER_X=0
USER_N=CMATCH(USER_A,++USER_X,1,1)
IF USER_X==1
PRINTL value
ENDIF
PRINTV 1/(USER_X-1)
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA178")
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 7 && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("skipped increment was treated as executed: %#v", result.Diagnostics)
		}
	}
}

func TestCMATCHCommandGuardedIncrement(t *testing.T) {
	for _, test := range []struct {
		name, start, divisor string
	}{
		{"invalid range", "1", "USER_X-1"},
		{"valid range", "0", "USER_X"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n#DIM USER_X\n"), 0o600)
			source := fmt.Sprintf("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nCMATCH USER_A,++USER_X,%s,1\nIF USER_X==1\nPRINTL value\nENDIF\nPRINTV 1/(%s)\nRETURN\n", test.start, test.divisor)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA178")
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 6 &&
					(test.name == "invalid range" && strings.Contains(diagnostic.Message, "provably true") ||
						test.name == "valid range" && strings.Contains(diagnostic.Message, "provably false")) {
					t.Fatalf("incorrect command target state: %#v", result.Diagnostics)
				}
			}
		})
	}
}

func TestCMATCHCommandDoesNotKeepOldResult(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n"), 0o600)
	source := `@MAIN
DELALLCHARA
ADDVOIDCHARA
RESULT=0
CMATCH USER_A,0,0,1
PRINTV 1/RESULT
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
}
