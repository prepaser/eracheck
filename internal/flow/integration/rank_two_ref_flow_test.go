package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestRankTwoRefReturnProductionBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, declaration, assignment, returned string
		want                                    bool
	}{
		{"local", "#DIM GRID,2,3", "GRID:0:1 = 7", "USER_A:0:1", true},
		{"last element", "#DIM GRID,2,3", "GRID:1:2 = 7", "USER_A:1:2", true},
		{"swapped extents", "#DIM GRID,3,2", "GRID:2:1 = 7", "USER_A:2:1", true},
		{"unknown value", "#DIM GRID,2,3", "GRID:0:1 = RAND:10", "USER_A:0:1", false},
		{"wrong element", "#DIM GRID,2,3", "GRID:0:0 = 7", "USER_A:0:1", false},
		{"partial index", "#DIM GRID,2,3", "GRID:0:1 = 7", "USER_A:0", false},
		{"rank one actual", "#DIM GRID,3", "GRID:1 = 7", "USER_A:0:1", false},
		{"rank three actual", "#DIM GRID,2,3,4", "GRID:0:1:0 = 7", "USER_A:0:1", false},
		{"ref actual", "#DIM REF GRID,0,0", "", "USER_A:0:1", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			prefix := "@MAIN\n" + test.declaration + "\n" + test.assignment
			if test.name == "ref actual" {
				prefix = "@MAIN\n#DIM USER_GRID,2,3\nCALL WRAPPER,USER_GRID\nRETURN\n@WRAPPER(GRID)\n#DIM REF GRID,0,0"
			}
			source := prefix +
				"\nIF READ_GRID(GRID) == 7\nPRINTL observed\nENDIF\n" +
				"@READ_GRID(USER_A)\n#FUNCTION\n#DIM REF USER_A,0,0\nRETURNF " + test.returned + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "rank one actual" || test.name == "rank three actual" {
				assertNoUnexpectedErrors(t, result, "ERA172")
				if !hasAnyDiagnostic(result, "ERA172") {
					t.Fatalf("rank-mismatch control was not rejected: %#v", result.Diagnostics)
				}
			} else {
				assertNoUnexpectedErrors(t, result)
			}
			line := strings.Count(source[:strings.Index(source, "IF READ_GRID")], "\n") + 1
			got := hasDiagnostic(result, "ERA200", line)
			optionalProof := test.name == "wrong element" || test.name == "ref actual"
			if got != test.want && !(got && optionalProof) {
				t.Fatalf("condition certified=%v, want=%v: %#v", got, test.want, result.Diagnostics)
			}
			if got && optionalProof {
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA200" && diagnostic.Line == line && diagnostic.Message != "condition is provably false from abstract data flow" {
						t.Fatalf("condition was proved with the wrong truth: %#v", diagnostic)
					}
				}
			}
		})
	}
}

func TestRankTwoRefReturnAuthenticatesGlobalArray(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL GRID,2,3\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nGRID:1:2 = 7\nIF READ_GRID(GRID) == 7\nPRINTL observed\nENDIF\n@READ_GRID(USER_A)\n#FUNCTION\n#DIM REF USER_A,0,0\nRETURNF USER_A:1:2\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("global array return not certified: %#v", result.Diagnostics)
	}
}
