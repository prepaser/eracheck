package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBranchRefArithmeticCertifiedLeaf(t *testing.T) {
	for _, test := range []struct {
		name, dims, ref, setup, value, result string
		want                                  bool
	}{
		{"add", "2", "0", "TABLE:0=6\n", "USER_REF:0+1", "7", true},
		{"subtract left", "2", "0", "TABLE:0=6\n", "9-USER_REF:0", "3", true},
		{"multiply", "2", "0", "TABLE:0=6\n", "(USER_REF:0-1)*(-2)", "-10", true},
		{"rank two", "2,3", "0,0", "TABLE:1:2=6\n", "USER_REF:1:2+1", "7", true},
		{"formal coordinate", "2", "0", "TABLE:0=6\n", "USER_REF:ARG+1", "7", true},
		{"missing times zero", "2", "0", "", "USER_REF:0*0", "0", false},
		{"outside times zero", "2", "0", "TABLE:2=6\n", "USER_REF:2*0", "0", false},
		{"overflow", "2", "0", "TABLE:0=9223372036854775807\n", "USER_REF:0+1", "-9223372036854775808", false},
		{"twice same leaf", "2", "0", "TABLE:0=6\n", "USER_REF:0+USER_REF:0", "12", false},
		{"two leaves", "2", "0", "TABLE:0=6\nTABLE:1=1\n", "USER_REF:0+USER_REF:1", "7", false},
		{"numeric formal outside index", "2", "0", "TABLE:0=6\n", "USER_REF:0+ARG", "6", false},
		{"affine coordinate plus read", "2", "0", "TABLE:1=6\n", "USER_REF:(ARG+1)+1", "7", true},
		{"nested affine coordinate", "3", "0", "TABLE:2=6\n", "USER_REF:((ARG+1)+1)", "7", false},
		{"division", "2", "0", "TABLE:0=6\n", "USER_REF:0/2", "3", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := "@F(USER_REF,ARG)\n#FUNCTION\n#DIM REF USER_REF," + test.ref + "\nIF ARG==0\nRETURNF " + test.value + "\nELSE\nRETURNF 99\nENDIF\n"
			prefix := function + "@MAIN\n#DIM TABLE," + test.dims + "\n" + test.setup
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(prefix+"IF F(TABLE,0)!="+test.result+"\nPRINTL body\nENDIF\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA138")
			if got := hasDiagnostic(result, "ERA200", strings.Count(prefix, "\n")+1); got != test.want {
				t.Fatalf("condition=%v, want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}
