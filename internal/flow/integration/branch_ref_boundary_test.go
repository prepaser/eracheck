package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestBranchRefChoiceRequiresIndependentOrigin(t *testing.T) {
	source := "@MAIN(ARG)\n#DIM TABLE,2\n#DIM IDX\nIDX=0\nIF ARG\nLOCAL=READ(TABLE)\nENDIF\nTABLE:0=7\nIF PICK(TABLE,IDX)!=7\nPRINTL body\nENDIF\n@READ(USER_A)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:0\n@PICK(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF\n"
	assertBranchChoiceOrigin(t, source)
	branch := strings.ReplaceAll(source, "READ(TABLE)", "READ(TABLE,0)")
	branch = strings.Replace(branch, "@READ(USER_A)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:0", "@READ(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF", 1)
	assertBranchChoiceOrigin(t, branch)
}

func TestScalarBranchChoiceRequiresIndependentOrigin(t *testing.T) {
	source := "@MAIN(ARG)\n#DIM TABLE,2\n#DIM IDX\nIDX=0\nIF ARG\nLOCAL=READ(TABLE)\nENDIF\nTABLE:0=7\nIF PICK(IDX)!=7\nPRINTL body\nENDIF\n@READ(USER_A)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:0\n@PICK(ARG)\n#FUNCTION\nIF ARG==0\nRETURNF 7\nELSE\nRETURNF 8\nENDIF\n"
	assertBranchChoiceOrigin(t, source)
}

func assertBranchChoiceOrigin(t *testing.T, source string) {
	t.Helper()
	for _, certified := range []bool{false, true} {
		current := source
		if certified {
			current = strings.Replace(current, "#DIM IDX\n", "#DIM IDX\n#DIM VALUE\n", 1)
			current = strings.Replace(current, "LOCAL=", "VALUE=", 1)
		}
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(current), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result)
		line := strings.Count(current[:strings.Index(current, "IF PICK(")], "\n") + 1
		if got := hasDiagnostic(result, "ERA200", line); got != certified {
			t.Fatalf("choice origin certified=%v, diagnostic=%v: %#v", certified, got, result.Diagnostics)
		}
	}
}

func TestSelectedBranchRefBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, dims, setup, call, header, ref, condition, yes, no string
		want                                                     bool
	}{
		{"true", "2", "TABLE:0=7", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", true},
		{"false", "2", "TABLE:1=7", "F(TABLE,1)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", true},
		{"invalid formal extent", "3", "TABLE:2=7", "F(TABLE,0)", "USER_A,ARG", "1", "ARG==0", "USER_A:2", "USER_A:0", false},
		{"formal coordinate", "3", "TABLE:2=7", "F(TABLE,0,2)", "USER_A,ARG:0,ARG:1", "0", "ARG==0", "USER_A:(ARG:1)", "USER_A:0", true},
		{"rank two", "2,3", "TABLE:1:2=7", "F(TABLE,0,2)", "USER_A,ARG:0,ARG:1", "0,0", "ARG==0", "USER_A:1:(ARG:1)", "USER_A:0:0", true},
		{"scalar actual", "2", "#DIM IDX\nIDX=1\nTABLE:1=7", "F(TABLE,IDX)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", true},
		{"element actual", "2", "#DIM IDX,1\nIDX:0=1\nTABLE:1=7", "F(TABLE,IDX:0)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", true},
		{"missing selected", "2", "TABLE:0=7", "F(TABLE,1)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", false},
		{"unknown choice", "2", "TABLE:0=7\nTABLE:1=7", "F(TABLE,ARG)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", false},
		{"outside", "2", "TABLE:2=7", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:2", "USER_A:1", false},
		{"wrong rank", "2,2", "TABLE:0:0=7", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", false},
		{"explicit trailing default", "2", "TABLE:0=7", "F(TABLE)", "USER_A,ARG=0", "0", "ARG==0", "USER_A:0", "USER_A:1", true},
		{"partial write", "2", "IF ARG\nTABLE:0=7\nENDIF", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", false},
		{"arithmetic read", "2", "TABLE:0=6", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:0+1", "USER_A:1", true},
		{"arithmetic coordinate", "2", "TABLE:1=7", "F(TABLE,0)", "USER_A,ARG", "0", "ARG==0", "USER_A:(ARG+1)", "USER_A:0", true},
		{"arithmetic actual", "2", "TABLE:1=7", "F(TABLE,0+1)", "USER_A,ARG", "0", "ARG==0", "USER_A:0", "USER_A:1", false},
		{"REF condition", "2", "TABLE:0=0\nTABLE:1=7", "F(TABLE,0)", "USER_A,ARG", "0", "USER_A:0==0", "USER_A:1", "USER_A:0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix := "@MAIN(ARG)\n#DIM TABLE," + test.dims + "\n" + test.setup + "\n"
			source := prefix + "IF " + test.call + " != 7\nPRINTL body\nENDIF\n@F(" + test.header + ")\n#FUNCTION\n#DIM REF USER_A," + test.ref + "\nIF " + test.condition + "\nRETURNF " + test.yes + "\nELSE\nRETURNF " + test.no + "\nENDIF\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "invalid formal extent" {
				if !hasAnyDiagnostic(result, "ERA170") {
					t.Fatalf("invalid REF extent was accepted: %#v", result.Diagnostics)
				}
				assertNoUnexpectedErrors(t, result, "ERA170", "ERA176")
			} else if test.name == "wrong rank" {
				if !hasAnyDiagnostic(result, "ERA172") {
					t.Fatalf("mismatched REF rank was accepted: %#v", result.Diagnostics)
				}
				assertNoUnexpectedErrors(t, result, "ERA172")
			} else {
				assertNoUnexpectedErrors(t, result)
			}
			line := strings.Count(prefix, "\n") + 1
			got := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == line {
					got = diagnostic.Message == "condition is provably false from abstract data flow" && diagnostic.Proof != nil
				}
			}
			if got != test.want {
				t.Fatalf("condition=%v want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}
