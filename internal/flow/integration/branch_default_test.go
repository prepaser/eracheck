package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestBranchReturnExplicitConstantDefaults(t *testing.T) {
	for _, test := range []struct {
		name, header, declarations, condition, call, setup string
		want                                               bool
	}{
		{"zero actuals", "ARG=0", "", "ARG==0", "F()", "", true},
		{"supplied", "ARG=1", "", "ARG==0", "F(0)", "", true},
		{"expression default", "ARG=1+2", "", "ARG==3", "F()", "", true},
		{"two defaults", "ARG:0=2,ARG:1=3", "", "ARG:0+ARG:1==5", "F()", "", true},
		{"trailing", "ARG:0,ARG:1=3", "", "ARG:0+ARG:1==5", "F(2)", "", true},
		{"fixed slot", "ARG:1=3", "", "ARG:1==3", "F()", "", true},
		{"dynamic", "ARG=RAND:2", "", "ARG==0", "F()", "", false},
		{"formal dependent", "ARG:0=2,ARG:1=ARG:0", "", "ARG:0==ARG:1", "F()", "", false},
		{"implicit default", "ARG", "", "ARG==0", "F()", "", false},
		{"middle omission", "ARG:0=2,ARG:1=3", "", "ARG:0+ARG:1==5", "F(,3)", "", false},
		{"unknown supplied", "ARG=0", "", "ARG==0", "F(ARG)", "", false},
		{"global default", "ARG=GLOBAL", "", "ARG==0", "F()", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@F(" + test.header + ")\n#FUNCTION\n" + test.declarations + "\nIF " + test.condition + "\nRETURNF 7\nELSE\nRETURNF 8\nENDIF\n@MAIN(ARG)\n" + test.setup + "\n"
			assertBranchDiagnostic(t, source, "IF "+test.call+"!=7", test.want)
		})
	}
}

func TestBranchRefReturnDefaultDoesNotGrantPreservation(t *testing.T) {
	function := "@F(USER_A,ARG=0)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF\n"
	setup := function + "@MAIN\n#DIM TABLE,2\n#DIM VALUE\nTABLE:0=7\n"
	assertNoUnexpectedErrors(t, assertBranchDiagnostic(t, setup, "IF F(TABLE)!=7", true))
	assertNoUnexpectedErrors(t, assertBranchDiagnostic(t, setup+"VALUE=F(TABLE)\n", "IF TABLE:0!=7", false))
}

func assertBranchDiagnostic(t *testing.T, prefix, condition string, want bool) Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(prefix+condition+"\nPRINTL body\nENDIF\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := hasDiagnostic(result, "ERA200", strings.Count(prefix, "\n")+1); got != want {
		t.Fatalf("%s: condition=%v want %v: %#v", condition, got, want, result.Diagnostics)
	}
	return result
}
