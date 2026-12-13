package integration

import (
	"path/filepath"
	"testing"
)

func TestCertifiedSummaryPrecisionRegressions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
		code         string
	}{
		{"qualified-ref", "@MAIN\nARG@MAIN=0\nCALL SET,ARG@MAIN\nIF ARG@MAIN != 1\nPRINTL impossible\nENDIF\nRETURN\n@SET(USER_X)\n#DIM REF USER_X\nUSER_X=1\nRETURN\n", 4, "ERA200"},
		{"qualified-zero-divisor", "@MAIN\nARG@MAIN=0\nPRINTV 1/ARG@MAIN\nRETURN\n", 3, "ERA146"},
		{"qualified-array-index", "@MAIN\n#DIM USER_A,2\nLOCAL@MAIN=99\nPRINTV USER_A:LOCAL@MAIN\nRETURN\n", 4, "ERA138"},
		{"qualified-array-condition", "@MAIN\nARG@MAIN:0=1\nIF ARG@MAIN:0!=1\nPRINTL impossible\nENDIF\nRETURN\n", 3, "ERA200"},
		{"literal-form", "@MAIN\n#DIM USER_N\nCALL WRAP,USER_N\nIF USER_N != 7\nPRINTL impossible\nENDIF\nRETURN\n@WRAP(USER_X)\n#DIM REF USER_X\nCALLFORM SET,USER_X\nRETURN\n@SET(USER_Y)\n#DIM REF USER_Y\nUSER_Y=7\nRETURN\n", 4, "ERA200"},
		{"non-returning-returnf", "@MAIN\n#DIM USER_X\nUSER_X=WRAP()\nPRINTL unreachable\nRETURN\n@WRAP\n#FUNCTION\nRETURNF STOP()\n@STOP\n#FUNCTION\nWHILE 1\nWEND\nRETURNF 0\n", 4, "ERA200"},
		{"folded-condition", "@MAIN\n#DIM USER_A\nIF user_a<0 && USER_A>0\nPRINTL impossible\nENDIF\nRETURN\n", 4, "ERA200"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA138", "ERA146")
			if !hasDiagnostic(result, test.code, test.line) {
				t.Fatalf("expected %s at %d: %+v", test.code, test.line, result.Diagnostics)
			}
		})
	}
}
