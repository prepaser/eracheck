package integration

import (
	"path/filepath"
	"testing"
)

func TestBranchReturnUsesExactCallActual(t *testing.T) {
	source := `@VALUE(ARG)
#FUNCTION
IF ARG == 0
RETURNF 1
ELSEIF ARG == 1
RETURNF 2
ELSE
RETURNF 3
ENDIF
@MAIN
IF VALUE(0) != 1
PRINTL impossible
ENDIF
IF VALUE(1) != 2
PRINTL impossible
ENDIF
IF VALUE(9) != 3
PRINTL impossible
ENDIF
IF VALUE(0) != 1
PRINTL impossible
ENDIF
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	seen := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Message == "condition is provably false from abstract data flow" {
			seen[diagnostic.Line] = true
		}
	}
	for _, line := range []int{11, 14, 17, 20} {
		if !seen[line] {
			t.Fatalf("missing false condition at %d: %+v", line, result.Diagnostics)
		}
	}
}

func TestBranchReturnUnknownActualRemainsConservative(t *testing.T) {
	source := `@VALUE(ARG)
#FUNCTION
IF ARG == 0
RETURNF 1
ELSE
RETURNF 2
ENDIF
@MAIN
#DIM USER_INPUT
USER_INPUT = RAND:2
IF VALUE(USER_INPUT) != 1
PRINTL maybe
ENDIF
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("unknown branch actual became a proof: %+v", result.Diagnostics)
		}
	}
}

func TestBranchReturnKeepsFormalSlotsDistinct(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF SLOT_VALUE(7,0) != 1\nPRINTL impossible\nENDIF\nIF SLOT_VALUE(0,7) != 2\nPRINTL impossible\nENDIF\n@SLOT_VALUE(ARG:1,ARG:0)\n#FUNCTION\nIF ARG == 0\nRETURNF 1\nELSE\nRETURNF 2\nENDIF\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 2) || !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("formal slots were not bound independently: %#v", result.Diagnostics)
	}
}
