package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCertifiedDefaultArgumentsThroughAnalyze(t *testing.T) {
	for _, test := range []struct {
		name, header, declarations, expression, call string
		want                                         bool
	}{
		{"numeric trailing", "@F(ARG, EXTRA = 3)", "#DIM EXTRA", "ARG + EXTRA", "F(VALUE) != 4", true},
		{"numeric omitted", "@F(ARG = 3)", "", "ARG", "F() != 3", true},
		{"supplied adjacent", "@F(ARG, EXTRA = 3)", "#DIM EXTRA", "ARG + EXTRA", "F(VALUE, ARG) != 4", false},
		{"dynamic default", "@F(ARG, EXTRA = RAND:2)", "#DIM EXTRA", "ARG + EXTRA", "F(VALUE) != 4", false},
		{"declared formal constant", "@F(USER_INPUT)", "#DIM USER_INPUT", "0", "F(VALUE) != 0", true},
		{"declared formal identity", "@F(USER_INPUT)", "#DIM USER_INPUT", "USER_INPUT", "F(VALUE) != 1", true},
		{"indexed formal is not scalar", "@F(ARG:1 = 3)", "", "ARG", "F() != 3", false},
		{"distinct exact formal slots", "@F(ARG = 1, ARG:1 = 3)", "", "ARG", "F() != 3", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := test.header + "\n#FUNCTION\n" + test.declarations + "\nRETURNF " + test.expression + "\n@MAIN\n#DIM VALUE\nVALUE = 1\n"
			line := strings.Count(source, "\n") + 1
			source += "IF " + test.call + "\nPRINTL branch\nENDIF\n"
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := era200Lines(result)[line]; got != test.want {
				t.Fatalf("got %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestStringDefaultWithCertifiedFormalReturn(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARGS = \"ok\")\n#FUNCTIONS\nRETURNF ARGS\n@MAIN\nIF F() != \"ok\"\nPRINTL branch\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("certified string formal return was not used: %+v", result.Diagnostics)
	}
}

func TestImplicitReturnPathIsNotFlattenedIntoCertifiedDefault(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG = 1)\n#FUNCTION\nIF ARG\nRETURNF 1\nENDIF\n@MAIN\nIF F(1) != 1\nPRINTL branch\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if era200Lines(result)[7] {
		t.Fatalf("implicit return path was certified: %+v", result.Diagnostics)
	}
}
