package integration

import (
	"path/filepath"
	"slices"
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

func TestBranchReturnUsesFalseContinuation(t *testing.T) {
	for _, body := range []string{
		"SIF ARG\nRETURNF 0\nRETURNF 3",
		"IF ARG\nRETURNF 0\nENDIF\nRETURNF 3",
		"IF ARG\nRETURNF 0\nELSE\nRETURNF 3\nENDIF",
		"IF ARG == 2\nRETURNF 4\nELSEIF ARG == 1\nRETURNF 0\nENDIF\nRETURNF 3",
	} {
		for _, tc := range []struct {
			arg  string
			want []int
		}{{"1", []int{4}}, {"0", nil}, {"RAND(2)", nil}} {
			source := "@MAIN\n#DIM USER_X\nUSER_X=TEST_VALUE(" + tc.arg + ")\nPRINTV 1/USER_X\nRETURN\n@TEST_VALUE(ARG)\n#FUNCTION\n" + body + "\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			lines := diagnosticLines(result.Diagnostics, "ERA146")
			if !slices.Equal(lines, tc.want) {
				t.Errorf("TEST_VALUE(%s) with %q: ERA146 lines %v, want %v", tc.arg, body, lines, tc.want)
			}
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
