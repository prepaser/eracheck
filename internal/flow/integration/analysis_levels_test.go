package integration

import (
	"path/filepath"
	"strings"
	"testing"

	flow "github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSourceResultUsesStableEmptyOutputAndUniqueFunctionCount(t *testing.T) {
	builder := model.NewIRBuilder(nil)
	name := builder.Intern("SAME")
	project := model.NewProject([]string{"main.erb"}, []model.SourceFile{{
		ID: 1, IR: builder.Reader(), Functions: []model.FunctionRange{{Name: name}, {Name: name}},
	}})
	result, err := flow.SourceResult(project, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Functions != 1 || result.Diagnostics == nil {
		t.Fatalf("source result = %#v", result)
	}
}

func TestMediumAnalysisInvalidatesUnknownCallEffects(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X\nUSER_X = 0\nCALL UNKNOWN,USER_X\nPRINTV 1 / USER_X\nRETURN\n@UNKNOWN(USER_REF)\n#DIM REF USER_REF,0\nUSER_REF = 1\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(root, model.Config{AnalysisLevel: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("unknown call preserved an uncertified value: %#v", result.Diagnostics)
	}
	control := analyzeSource(t, strings.Replace(source, "CALL UNKNOWN,USER_X\n", "", 1), model.Config{AnalysisLevel: "medium"})
	assertNoUnexpectedErrors(t, control, "ERA146")
	if !hasDiagnostic(control, "ERA146", 4) {
		t.Fatalf("zero divisor without the call was not diagnosed: %#v", control.Diagnostics)
	}
}
