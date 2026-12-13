package integration

import (
	"path/filepath"
	"testing"
)

func TestBranchReturnUsesSelectedReadonlyRefElement(t *testing.T) {
	source := `@F(USER_A,ARG)
#FUNCTION
#DIM REF USER_A,0
IF ARG == 0
RETURNF USER_A:0
ELSE
RETURNF USER_A:1
ENDIF
@MAIN
#DIM TABLE,2
TABLE:0 = 7
IF F(TABLE,0) != 7
PRINTL impossible
ENDIF
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 12) {
		t.Fatalf("selected REF element was not folded: %#v", result.Diagnostics)
	}
}

func TestBranchReturnMissingReadonlyRefElementRemainsUnknown(t *testing.T) {
	source := `@F(USER_A,ARG)
#FUNCTION
#DIM REF USER_A,0
IF ARG == 0
RETURNF USER_A:1
ELSE
RETURNF USER_A:1
ENDIF
@MAIN
#DIM TABLE,2
TABLE:0 = 7
IF F(TABLE,0) != 7
PRINTL maybe
ENDIF
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("missing selected REF element became a proof: %#v", result.Diagnostics)
		}
	}
}
