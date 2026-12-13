package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestFunctionSummaryReturnFieldsAreSourceCertified(t *testing.T) {
	lines := []string{
		"@CONST", "#FUNCTION", "RETURNF 8",
		"@ADD(VALUE)", "#FUNCTION", "RETURNF VALUE + 1",
		"@STRING_FUNC", "#FUNCTIONS", "RETURNF TOUPPER(\"abc\")",
	}
	functions := map[string]flowir.Function{
		"CONST":       {Name: "CONST", Expression: true, Definite: true},
		"ADD":         {Name: "ADD", Expression: true, ParamNames: []string{"VALUE"}, ParamTargets: []string{"VALUE"}, ParamRefs: []bool{false}, ParamCount: 1, Definite: true},
		"STRING_FUNC": {Name: "STRING_FUNC", Expression: true, StringReturn: true, Definite: true},
	}
	summaries := solveSummaryReturnTestSummaries(summaryTestBodies("test.erb", lines, functions), functions)
	constantSummary := summaries["CONST"]
	if constantSummary.Certified&(flowcall.SummaryCertifiedReturnValue|flowcall.SummaryCertifiedPurity) !=
		flowcall.SummaryCertifiedReturnValue|flowcall.SummaryCertifiedPurity {
		t.Fatalf("constant certification = %09b", constantSummary.Certified)
	}
	parameterSummary := summaries["ADD"]
	want := flowcall.SummaryCertifiedReturnExpression | flowcall.SummaryCertifiedDependencies | flowcall.SummaryCertifiedPurity
	if parameterSummary.Certified&want != want {
		t.Fatalf("parameter certification = %09b", parameterSummary.Certified)
	}
	stringSummary := summaries["STRING_FUNC"]
	if stringSummary.Certified&(flowcall.SummaryCertifiedReturnValue|flowcall.SummaryCertifiedPurity) !=
		flowcall.SummaryCertifiedReturnValue|flowcall.SummaryCertifiedPurity {
		t.Fatalf("string certification = %09b, value=%#v", stringSummary.Certified, stringSummary.ReturnValue)
	}
}
