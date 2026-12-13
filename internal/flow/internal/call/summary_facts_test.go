package call

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFunctionSummaryFactsExposeExactAndParameterReturns(t *testing.T) {
	arena, id, ok := flowir.ParseScratchExpr("ARG+1")
	if !ok {
		t.Fatal("failed to parse summary expression")
	}
	summaries := map[string]Summary{
		"EXACT": {
			ReturnValue: flowvalue.Constant(7),
			Certified:   SummaryCertifiedReturnValue,
		},
		"PARAM": {
			ReturnExpression: "ARG+1",
			ReturnExpr:       flowir.ExprRef{Arena: &arena, ID: id},
			ReturnParams:     []string{"ARG"},
			ReturnDeps:       ReturnDependencySet{Formals: []uint64{1}},
			ReturnPure:       true,
			Certified: SummaryCertifiedReturnExpression | SummaryCertifiedDependencies |
				SummaryCertifiedPurity,
		},
	}
	facts := FunctionSummaryFacts(summaries)
	if !facts["$FUNC:EXACT"].IsConstant() || facts["$FUNC:EXACT"].Min != 7 ||
		facts["$SUMMARY:PARAM"].Text != "ARG+1" ||
		facts["$SUMMARY:PARAM"].Dependencies != "ARG" ||
		!facts["$PUREFUNC:PARAM"].IsConstant() {
		t.Fatalf("facts = %#v", facts)
	}
}

func TestFunctionSummaryFactsSuppressUncertifiedFields(t *testing.T) {
	summaries := map[string]Summary{
		"VALUE": {ReturnValue: flowvalue.Constant(7), ReturnPure: true},
	}
	if facts := FunctionSummaryFacts(summaries); len(facts) != 0 {
		t.Fatalf("uncertified facts = %#v", facts)
	}
}
