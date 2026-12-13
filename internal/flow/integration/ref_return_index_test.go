package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadOnlyRefReturnUsesExactIndexArgument(t *testing.T) {
	for _, test := range []struct {
		name, declaration, setup, call, header, ref, result string
		want                                                bool
	}{
		{"literal", "#DIM TABLE,3", "TABLE:2 = 7", "F(TABLE,2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", true},
		{"scalar", "#DIM TABLE,3\n#DIM IDX", "TABLE:2 = 7\nIDX = 2", "F(TABLE,IDX)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", true},
		{"element", "#DIM TABLE,3\n#DIM IDX,1", "TABLE:2 = 7\nIDX:0 = 2", "F(TABLE,IDX:0)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", true},
		{"rank two", "#DIM TABLE,2,3", "TABLE:1:2 = 7", "F(TABLE,1,2)", "@F(USER_A,ARG:0,ARG:1)", "#DIM REF USER_A,0,0", "USER_A:ARG:(ARG:1)", true},
		{"mixed coordinate", "#DIM TABLE,2,3", "TABLE:1:2 = 7", "F(TABLE,2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0,0", "USER_A:1:ARG", true},
		{"rank two affine coordinate", "#DIM TABLE,2,3", "TABLE:1:2 = 7", "F(TABLE,1)", "@F(USER_A,ARG)", "#DIM REF USER_A,0,0", "USER_A:1:(ARG+1)", true},
		{"permuted slots", "#DIM TABLE,2,3", "TABLE:1:2 = 7", "F(TABLE,2,1)", "@F(USER_A,ARG:1,ARG:0)", "#DIM REF USER_A,0,0", "USER_A:ARG:(ARG:1)", true},
		{"unknown", "#DIM TABLE,3\n#DIM IDX", "TABLE:2 = 7", "F(TABLE,IDX)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"negative", "#DIM TABLE,3", "TABLE:2 = 7", "F(TABLE,-1)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"outside", "#DIM TABLE,3", "TABLE:2 = 7", "F(TABLE,3)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"wrong axis", "#DIM TABLE,2,3", "TABLE:1:2 = 7", "F(TABLE,2,1)", "@F(USER_A,ARG:0,ARG:1)", "#DIM REF USER_A,0,0", "USER_A:ARG:(ARG:1)", false},
		{"partial write", "#DIM TABLE,3", "IF ARG\nTABLE:2 = 7\nENDIF", "F(TABLE,2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"unknown call", "#DIM TABLE,3", "TABLE:2 = 7\nCALL UNKNOWN", "F(TABLE,2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"alias", "#DIM REF TABLE,0", "TABLE:2 = 7", "F(TABLE,2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"arithmetic coordinate", "#DIM TABLE,3", "TABLE:2 = 7", "F(TABLE,1)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:(ARG+1)", true},
		{"negative coordinate", "#DIM TABLE,3", "TABLE:0 = 7", "F(TABLE,-2)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:(ARG+1)", false},
		{"coordinate overflow", "#DIM TABLE,3", "TABLE:0 = 7", "F(TABLE,9223372036854775807)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:(ARG+1)", false},
		{"arithmetic actual", "#DIM TABLE,3", "TABLE:2 = 7", "F(TABLE,1+1)", "@F(USER_A,ARG)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"omitted index", "#DIM TABLE,3", "TABLE:0 = 7", "F(TABLE)", "@F(USER_A,ARG=0)", "#DIM REF USER_A,0", "USER_A:ARG", false},
		{"partial tuple", "#DIM TABLE,2,3", "TABLE:0:1 = 7", "F(TABLE,1)", "@F(USER_A,ARG)", "#DIM REF USER_A,0,0", "USER_A:ARG", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			prefix := "@MAIN(ARG)\n" + test.declaration + "\n" + test.setup + "\n"
			if test.name == "alias" {
				prefix = "@MAIN\n#DIM USER_ACTUAL,3\nCALL WRAPPER,USER_ACTUAL\nRETURN\n@WRAPPER(TABLE)\n" + test.declaration + "\n" + test.setup + "\n"
			}
			source := prefix + "IF " + test.call + " != 7\nPRINTL body\nENDIF\n" + test.header + "\n#FUNCTION\n" + test.ref + "\nRETURNF " + test.result + "\n"
			if test.name == "unknown call" {
				source += "@UNKNOWN\nIF RAND:2\nTHROW failure\nENDIF\nRETURN\n"
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			line := strings.Count(prefix, "\n") + 1
			got := hasDiagnostic(result, "ERA200", line)
			optionalProof := test.name == "alias" || test.name == "unknown call" || test.name == "arithmetic actual" || test.name == "omitted index"
			if got != test.want && !(got && optionalProof) {
				t.Fatalf("condition=%v, want %v: %#v", got, test.want, result.Diagnostics)
			}
			for _, diagnostic := range result.Diagnostics {
				if (test.want || optionalProof) && diagnostic.Code == "ERA200" && diagnostic.Line == line &&
					diagnostic.Message != "condition is provably false from abstract data flow" {
					t.Fatalf("wrong REF return value: %#v", diagnostic)
				}
			}
		})
	}
}

func TestReadOnlyRefIndexCoordinatesAreCallSpecific(t *testing.T) {
	var source strings.Builder
	source.WriteString("@MAIN\n#DIM TABLE,2,3\n")
	for row := range 2 {
		for column := range 3 {
			fmt.Fprintf(&source, "TABLE:%d:%d = %d\n", row, column, row*10+column)
		}
	}
	var lines []int
	for row := range 2 {
		for column := range 3 {
			fmt.Fprintf(&source, "TABLE:%d:%d = %d\n", row, column, row*10+column)
			lines = append(lines, strings.Count(source.String(), "\n")+1)
			fmt.Fprintf(&source, "IF F(TABLE,%d,%d) != %d\nPRINTL body\nENDIF\n", row, column, row*10+column)
		}
	}
	source.WriteString("@F(USER_A,ARG:0,ARG:1)\n#FUNCTION\n#DIM REF USER_A,0,0\nRETURNF USER_A:ARG:(ARG:1)\n")
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source.String()), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, line := range lines {
		if !hasDiagnostic(result, "ERA200", line) {
			t.Fatalf("missing exact coordinate at %d: %#v", line, result.Diagnostics)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA200" && diagnostic.Line == line && diagnostic.Message != "condition is provably false from abstract data flow" {
				t.Fatalf("call-specific coordinate was mixed: %#v", diagnostic)
			}
		}
	}
}

func TestReadOnlyRefCallsUseSeparatePreservationEvidence(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM TABLE,2\nTABLE:0=7\nTABLE:1=8\nIF F(TABLE,0)!=7\nPRINTL body\nENDIF\nIF F(TABLE,1)!=8\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:ARG\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 5) || !hasDiagnostic(result, "ERA200", 8) {
		t.Fatalf("certified REF preservation missing: %#v", result.Diagnostics)
	}
}

func TestReadOnlyRefReturnRejectsCalleeMutation(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM TABLE,3\nTABLE:2 = 7\nIF F(TABLE,1) != 7\nPRINTL body\nENDIF\n" +
		"@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nUSER_A:ARG = 9\nRETURNF USER_A:ARG\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 && diagnostic.Message != "condition is provably true from abstract data flow" {
			t.Fatalf("mutating REF return produced an incorrect condition: %#v", diagnostic)
		}
	}
}
