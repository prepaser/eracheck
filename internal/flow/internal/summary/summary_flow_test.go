package summary

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestStructuredReturnSummariesJoinReturningPaths(t *testing.T) {
	lines := []string{
		"@NUM", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 3", "ENDIF",
		"@TEXT", "#FUNCTIONS", "IF ARG", `RETURNF "same"`, "ELSE", `RETURNF "same"`, "ENDIF",
		"@DEFAULT", "#FUNCTION", "PRINTL side effect",
	}
	functions := map[string]flowir.Function{
		"NUM":     {Name: "NUM", Expression: true, Definite: true},
		"TEXT":    {Name: "TEXT", Expression: true, StringReturn: true, Definite: true},
		"DEFAULT": {Name: "DEFAULT", Expression: true, Definite: true},
	}
	bodies := summaryTestBodies("test.erb", lines, functions)
	values := solveSummaryReturnTestSummaries(bodies, functions)
	if value := values["NUM"].ReturnValue; !value.Known() || value.Min != 1 || value.Max != 3 {
		t.Fatalf("NUM = %#v", value)
	}
	if value := values["TEXT"].ReturnValue; value.Kind != flowvalue.StringValue || value.Text != "same" {
		t.Fatalf("TEXT = %#v", value)
	}
	if value := values["DEFAULT"].ReturnValue; !value.IsConstant() || value.Min != 0 {
		t.Fatalf("DEFAULT = %#v", value)
	}
}

func TestStructuredReturnSummariesRejectUnknownReturningPath(t *testing.T) {
	lines := []string{"@F", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF UNKNOWN", "ENDIF"}
	functions := map[string]flowir.Function{"F": {Name: "F", Expression: true, Definite: true}}
	values := solveSummaryReturnTestSummaries(summaryTestBodies("test.erb", lines, functions), functions)
	if values["F"].ReturnValue.Tracked() {
		t.Fatalf("F = %#v", values["F"])
	}
}

func TestStructuredReturnSummariesJoinSIFReturns(t *testing.T) {
	lines := []string{"@F", "#FUNCTION", "SIF ARG == 1", "RETURNF 1", "SIF ARG == 2", "RETURNF 2", "RETURNF 0"}
	functions := map[string]flowir.Function{"F": {Name: "F", Expression: true, Definite: true}}
	values := solveSummaryReturnTestSummaries(summaryTestBodies("test.erb", lines, functions), functions)
	value := values["F"].ReturnValue
	if !value.Known() || value.Min != 0 || value.Max != 2 {
		t.Fatalf("F = %#v", value)
	}
}
