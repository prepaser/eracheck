package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestReadOnlyRefExpressionPreservesReachingFacts(t *testing.T) {
	for _, test := range []struct {
		name, setup, statement, body string
		want                         bool
	}{
		{"read", "TABLE:0=7", "VALUE=F(TABLE,0)", "RETURNF USER_A:ARG", true},
		{"branch read", "TABLE:0=7", "VALUE=F(TABLE,0)", "IF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF", true},
		{"branch repeated", "TABLE:0=7", "VALUE=F(TABLE,0)+F(TABLE,1)", "IF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF", true},
		{"branch hidden write", "TABLE:0=7", "VALUE=F(TABLE,0)", "IF ARG==0\nRETURNF USER_A:0\nELSE\nUSER_A:0=8\nRETURNF USER_A:1\nENDIF", false},
		{"branch unknown write", "TABLE:0=7", "VALUE=F(TABLE,0)", "IF ARG==0\nRETURNF USER_A:0+UNKNOWN(USER_A)\nELSE\nRETURNF USER_A:1\nENDIF", false},
		{"branch missing argument", "TABLE:0=7", "VALUE=F(TABLE)", "IF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF", false},
		{"branch unknown argument call", "TABLE:0=7", "VALUE=F(TABLE,UNKNOWN(TABLE))", "IF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF", false},
		{"different actuals", "TABLE:0=7\nOTHER:0=8", "VALUE=F(OTHER,0)", "RETURNF USER_A:ARG", true},
		{"repeat", "TABLE:0=7", "VALUE=F(TABLE,0)\nVALUE=F(TABLE,0)", "RETURNF USER_A:ARG", true},
		{"same statement actuals", "TABLE:0=7\nOTHER:0=8", "VALUE=F(TABLE,0)+F(OTHER,0)", "RETURNF USER_A:ARG", true},
		{"same statement repeated call", "TABLE:0=7", "VALUE=F(TABLE,0)+F(TABLE,0)", "RETURNF USER_A:ARG", true},
		{"extra unknown call", "TABLE:0=7", "VALUE=F(TABLE,0)+UNKNOWN(TABLE)", "RETURNF USER_A:ARG", false},
		{"write", "TABLE:0=7", "VALUE=F(TABLE,0)", "USER_A:0=8\nRETURNF USER_A:ARG", false},
		{"unknown callee", "TABLE:0=7", "VALUE=F(TABLE,0)", "RETURNF USER_A:ARG+UNKNOWN(USER_A)", false},
		{"argument call", "TABLE:0=7", "VALUE=F(TABLE,UNKNOWN(TABLE))", "RETURNF USER_A:ARG", false},
		{"missing argument", "TABLE:0=7", "VALUE=F(TABLE)", "RETURNF USER_A:ARG", false},
		{"partial definition", "IF ARG\nTABLE:0=7\nENDIF", "VALUE=F(TABLE,0)", "RETURNF USER_A:ARG", false},
		{"uncertain destination", "TABLE:0=7", "LOCAL=F(TABLE,0)", "RETURNF USER_A:ARG", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			prefix := "@MAIN(ARG)\n#DIM TABLE,2\n#DIM OTHER,2\n#DIM VALUE\n" + test.setup + "\n" + test.statement + "\n"
			source := prefix + "IF TABLE:0 != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\n" + test.body + "\n@UNKNOWN(USER_REF)\n#FUNCTION\n#DIM REF USER_REF,0\nUSER_REF:0=RAND:2\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			line := strings.Count(prefix, "\n") + 1
			got := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == line {
					got = diagnostic.Message == "condition is provably false from abstract data flow"
				}
			}
			if got != test.want {
				t.Fatalf("preservation=%v want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestBranchRefPreservationRankTwo(t *testing.T) {
	for _, statement := range []string{"VALUE=F(TABLE,0)", "VALUE=F(TABLE,0)+F(TABLE,1)"} {
		root := t.TempDir()
		prefix := "@MAIN\n#DIM TABLE,2,2\n#DIM VALUE\nTABLE:1:0=7\n" + statement + "\n"
		source := prefix + "IF TABLE:1:0!=7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0,0\nIF ARG==0\nRETURNF USER_A:0:0\nELSE\nRETURNF USER_A:1:1\nENDIF\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result)
		if !hasDiagnostic(result, "ERA200", strings.Count(prefix, "\n")+1) {
			t.Fatalf("rank-two fact not preserved across %s: %#v", statement, result.Diagnostics)
		}
	}
}
