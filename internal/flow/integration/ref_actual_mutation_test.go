package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestRefActualMutationBlocksStaleSiblingFacts(t *testing.T) {
	for _, test := range []struct {
		name   string
		actual string
		want   bool
	}{
		{name: "prefix increment", actual: "++USER_TABLE:0", want: false},
		{name: "postfix decrement", actual: "USER_TABLE:0--", want: false},
		{name: "pure actual", actual: "0", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_TABLE,2\nUSER_TABLE:0 = 7\nIF USER_REF(USER_TABLE, " + test.actual + ") != 7\nPRINTL reached\nENDIF\nRETURN\n" +
				"@USER_REF(USER_INPUT,USER_ARG)\n#FUNCTION\n#DIM REF USER_INPUT,0\n#DIM USER_ARG\nRETURNF USER_INPUT:0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA200", 4); got != test.want {
				t.Fatalf("ERA200=%v want %v for %s: %#v", got, test.want, test.actual, result.Diagnostics)
			}
		})
	}
}
