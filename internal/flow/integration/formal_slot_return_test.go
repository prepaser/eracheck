package integration

import (
	"path/filepath"
	"testing"
)

func TestBranchReturnFormalSlotSpelling(t *testing.T) {
	for _, test := range []struct {
		condition string
		want      bool
	}{
		{"ARG == 1", true},
		{"ARG:0 == 1", true},
		{"ARG:(0) == 1", true},
		{"ARG:2 == 1", false},
		{"ARG:(0+0) == 1", false},
	} {
		t.Run(test.condition, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nIF F(0,1) != 7\nPRINTL body\nENDIF\n@F(ARG:1,ARG:0)\n#FUNCTION\nIF " + test.condition + "\nRETURNF ARG:1 + 7\nELSE\nRETURNF ARG:1 + 8\nENDIF\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA200", 2); got != test.want {
				t.Fatalf("condition=%v, want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}
