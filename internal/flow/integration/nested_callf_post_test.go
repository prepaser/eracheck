package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestNestedCallFRestoresCertifiedRefValue(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X, 1\nUSER_X = 1\nCALLF WRAP, USER_X\nRESULT = 1 / USER_X\nRETURN\n@SET(USER_A)\n#FUNCTION\n#DIM REF USER_A\nUSER_A = 0\nRETURNF 0\n@WRAP(USER_A)\n#FUNCTION\n#DIM REF USER_A\nCALLF SET, USER_A\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("nested CALLF lost the certified REF value: %+v", result.Diagnostics)
	}
}

func TestNestedCallFDetailedPostState(t *testing.T) {
	for _, test := range []struct {
		name, declaration, main, setter, wrapper string
	}{
		{
			"ref-element", "", "#DIM USER_X, 2\nUSER_X:1 = 1\nCALLF WRAP, USER_X\nRESULT = 1 / USER_X:1",
			"@SET(USER_A)\n#FUNCTION\n#DIM REF USER_A\nUSER_A:1 = 0\nRETURNF 0",
			"@WRAP(USER_A)\n#FUNCTION\n#DIM REF USER_A\nCALLF SET, USER_A\nRETURNF 0",
		},
		{
			"global", "#DIM GLOBAL USER_G\n", "USER_G = 1\nCALLF WRAP\nRESULT = 1 / USER_G",
			"@SET\n#FUNCTION\nUSER_G = 0\nRETURNF 0",
			"@WRAP\n#FUNCTION\nCALLF SET\nRETURNF 0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.declaration != "" {
				mustWriteFile(t, filepath.Join(root, "global.erh"), []byte(test.declaration), 0o600)
			}
			source := "@MAIN\n" + test.main + "\nRETURN\n" + test.setter + "\n" + test.wrapper + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 1+strings.Count(test.main, "\n")+1) {
				t.Fatalf("nested CALLF lost the certified post-state: %+v", result.Diagnostics)
			}
		})
	}
}
