package proof

import (
	"slices"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestRequiredDataFormCountsListsAndPlainChoices(t *testing.T) {
	for _, test := range []struct {
		commands []string
		want     bool
	}{
		{[]string{"PRINTDATA", "DATA", "DATAFORM", "ENDDATA"}, false},
		{[]string{"PRINTDATA", "DATA", "DATALIST", "DATAFORM", "ENDLIST", "ENDDATA"}, false},
		{[]string{"PRINTDATAL", "DATALIST", "DATA", "DATAFORM", "DATAFORM", "ENDLIST", "ENDDATA"}, true},
		{[]string{"STRDATA", "DATAFORM", "ENDDATA"}, true},
		{[]string{"DATAFORM"}, false},
		{[]string{"PRINTDATA", "DATALIST", "DATAFORM", "ENDDATA"}, false},
	} {
		at := slices.Index(test.commands, "DATAFORM")
		if got := floweval.RequiredDataForm(len(test.commands), at, func(index int) string { return test.commands[index] }); got != test.want {
			t.Errorf("%v: required=%v, want %v", test.commands, got, test.want)
		}
	}
}

func TestFormattedInvocationMustEvaluateUsesEvaluatedBranches(t *testing.T) {
	invocation := flowcall.SummaryInvocation{Target: "STOP", Site: 1}
	for source, want := range map[string]bool{
		"RETURNFORM {STOP()}":             true,
		"PRINTFORM {STOP()}":              true,
		"DATAFORM {STOP()}":               true,
		"PRINTFORM {1 && STOP()}":         true,
		"PRINTFORM {0 && STOP()}":         false,
		"PRINTFORM {1 ? STOP() # 0}":      true,
		"PRINTFORM {0 ? STOP() # 1}":      false,
		`PRINTFORM \@FLAG?{STOP()}#{0}\@`: false,
	} {
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		if got := floweval.InvocationMustEvaluate(ir, invocation, []flowcall.SummaryInvocation{invocation}); got != want {
			t.Errorf("%s: required=%t want=%t", source, got, want)
		}
	}
}

func TestFormattedFallbackDoesNotTreatRawStringTextAsCode(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`CALL F("{STOP()}")`))
	invocation := flowcall.SummaryInvocation{Target: "STOP", Site: 1}
	if floweval.InvocationMustEvaluate(ir, invocation, []flowcall.SummaryInvocation{invocation}) {
		t.Fatal("raw call argument text was treated as a formatted expression")
	}
}

func TestUnknownFormattedBranchesKeepWrapperReturning(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`PRINTFORM {FLAG ? STOP() # 0}`))
	invocation := flowcall.SummaryInvocation{Target: "STOP", Site: 1}
	if floweval.InvocationMustEvaluate(ir, invocation, []flowcall.SummaryInvocation{invocation}) {
		t.Fatal("unknown formatted branch became mandatory")
	}
}

func TestSkippedFormattedPrintKeepsWrapperReturning(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`PRINTFORM {STOP()}`))
	invocation := flowcall.SummaryInvocation{Target: "STOP", Site: 1, Optional: true}
	if floweval.InvocationMustEvaluate(ir, invocation, []flowcall.SummaryInvocation{invocation}) {
		t.Fatal("optional skipped formatted call became mandatory")
	}
}
