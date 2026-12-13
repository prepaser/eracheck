package integration

import (
	"path/filepath"
	"testing"
)

const summaryMainFile = testMainFile

func TestAbstractFlowUsesEquivalentBranchParameterReturns(t *testing.T) {
	directory := t.TempDir()
	source := `@MAIN
#DIM VALUE
VALUE = 0
IF WRAP(VALUE) != 1
PRINTL dead
ENDIF
@WRAP(ARG)
#FUNCTION
IF ARG == 0
RETURNF ARG + 1
ELSE
RETURNF ARG + 1
ENDIF
`
	mustWriteFile(t, filepath.Join(directory, summaryMainFile), []byte(source), 0644)
	result, err := Analyze(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			return
		}
	}
	t.Fatalf("missing summary-derived ERA200: %+v", result.Diagnostics)
}

func TestAbstractFlowIgnoresUnreachableDifferentParameterReturn(t *testing.T) {
	directory := t.TempDir()
	source := `@MAIN
#DIM VALUE
VALUE = 0
IF WRAP(VALUE) != 1
PRINTL dead
ENDIF
@WRAP(ARG)
#FUNCTION
IF 0
RETURNF ARG + 2
ELSE
RETURNF ARG + 1
ENDIF
`
	mustWriteFile(t, filepath.Join(directory, summaryMainFile), []byte(source), 0644)
	result, err := Analyze(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			return
		}
	}
	t.Fatalf("unreachable return blocked summary: %+v", result.Diagnostics)
}

func TestAbstractFlowCertifiesOnlyExactCompleteBranchParameterReturns(t *testing.T) {
	for _, test := range []struct {
		name  string
		body  string
		input string
		want  bool
	}{
		{
			name:  "partial",
			input: "0",
			body: `IF ARG == 0
RETURNF ARG + 1
ENDIF`,
		},
		{
			name:  "mixed",
			input: "0",
			want:  true,
			body: `IF ARG == 0
RETURNF ARG + 1
ELSE
RETURNF ARG + 2
ENDIF`,
		},
		{
			name:  "unknown selection",
			input: "ARG",
			body:  "IF ARG == 0\nRETURNF ARG + 1\nELSE\nRETURNF ARG + 2\nENDIF",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			source := "@MAIN(ARG)\n#DIM VALUE\nVALUE = " + test.input + "\nIF WRAP(VALUE) != 1\nPRINTL maybe\nENDIF\n" +
				"@WRAP(ARG)\n#FUNCTION\n" + test.body + "\n"
			mustWriteFile(t, filepath.Join(directory, summaryMainFile), []byte(source), 0644)
			result, err := Analyze(directory)
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA200", 4); got != test.want {
				t.Fatalf("certified=%v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestAbstractFlowRejectsRecursiveEquivalentBranchReturns(t *testing.T) {
	directory := t.TempDir()
	source := `@MAIN
IF LOOP(0)
PRINTL maybe
ENDIF
@LOOP(ARG)
#FUNCTION
IF ARG == 0
RETURNF LOOP(ARG)
ELSE
RETURNF LOOP(ARG)
ENDIF
`
	mustWriteFile(t, filepath.Join(directory, summaryMainFile), []byte(source), 0644)
	result, err := Analyze(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 2 {
			t.Fatalf("recursive summary produced ERA200: %+v", result.Diagnostics)
		}
	}
}
