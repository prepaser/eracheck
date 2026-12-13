package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestAuthenticatedVariableFormPreservation(t *testing.T) {
	for _, test := range []struct {
		body string
		want bool
	}{
		{`FORM_TEXT '= "{ABS(1)}"` + "\nPRINTFORMS FORM_TEXT", true},
		{"IF ARG\nFORM_TEXT '= \"{1}\"\nELSE\nFORM_TEXT '= \"{1}\"\nENDIF\nPRINTFORMS FORM_TEXT", true},
		{`FORM_TEXT '= "{SETVAR(\"VALUE\", 2)}"` + "\nPRINTFORMS FORM_TEXT", false},
		{"IF ARG\nFORM_TEXT '= \"{1}\"\nENDIF\nPRINTFORMS FORM_TEXT", false},
		{`FORM_TEXT '= "TEXT"` + "\nPRINTV GETVARS(FORM_TEXT)", true},
		{`FORM_TEXT '= "VALUE"` + "\nPRINTV GETVAR(FORM_TEXT)", true},
		{`FORM_TEXT '= "MISSING"` + "\nPRINTV GETVAR(FORM_TEXT)", false},
	} {
		dir := t.TempDir()
		source := "@MAIN\n#DIM VALUE\n#DIMS FORM_TEXT\n#DIMS TEXT\nVALUE = 1\n" + test.body + "\nIF VALUE != 1\nPRINTL branch\nENDIF\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		line := 6 + len(strings.Split(test.body, "\n"))
		if got := era200Lines(result)[line]; got != test.want {
			t.Fatalf("%s: got %v want %v: %+v", test.body, got, test.want, result.Diagnostics)
		}
	}
}

func TestEvaluatedSourceKeepsOnlyAuthenticatedFacts(t *testing.T) {
	for _, test := range []struct {
		statement string
		want      bool
	}{
		{`PRINTFORM literal {ABS(1)}`, true},
		{`PRINTFORMS "literal {ABS(1)}"`, true},
		{`IF @"{ABS(1)}" == "1"`, true},
		{`PRINTFORMS FORM_TEXT`, false},
		{`PRINTFORM {SETVAR("VALUE", 2)}`, false},
	} {
		t.Run(test.statement, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM VALUE\n#DIMS FORM_TEXT\nVALUE = 1\n" + test.statement + "\n"
			line := 6
			if len(test.statement) >= 3 && test.statement[:3] == "IF " {
				source += "ENDIF\n"
				line++
			}
			source += "IF VALUE != 1\nPRINTL dead\nENDIF\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := era200Lines(result)[line]; got != test.want {
				t.Fatalf("condition line %d: got %v, want %v: %+v", line, got, test.want, result.Diagnostics)
			}
		})
	}
}
