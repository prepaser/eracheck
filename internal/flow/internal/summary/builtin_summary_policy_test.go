package summary

import (
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestSummaryStateDependentBuiltinDoesNotPublishFormalExpression(t *testing.T) {
	for _, body := range []string{
		"#FUNCTION\nRETURNF RAND(ARG)",
		"#FUNCTIONS\nRETURNF GETDISPLAYLINE(ARG)",
		"#FUNCTIONS\nRETURNF STRFORM(TOSTR(ARG))",
	} {
		summaries := solveSummaryBuiltinPolicyFixture(body)
		if s := summaries["F"]; s.ReturnPure {
			t.Fatalf("state-dependent source published pure summary: %s", body)
		}
	}
}

func solveSummaryBuiltinPolicyFixture(body string) map[string]flowcall.Summary {
	lines := append([]string{"@F(ARG)"}, strings.Split(body, "\n")...)
	function := flowir.Function{
		Name: "F", Expression: true, Definite: true,
		StringReturn: strings.Contains(body, "#FUNCTIONS"),
		ParamNames:   []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{false},
	}
	bodies := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": function})
	plans := NewFunctionSummaryPlanConfig(bodies, map[string]flowir.Function{"F": function}, "")
	base := NewFunctionSummaryBase(bodies, map[string]flowir.Function{"F": function}, nil).
		WithPlans(plans).WithEngine("emuera-em")
	return base.Solve(
		bodies, nil, nil, nil, nil,
		map[string]bool{"RAND": true, "GETDISPLAYLINE": true, "STRFORM": true, "TOSTR": true},
		FunctionSummarySolveOptions{Available: map[string]bool{"F": true}},
	)
}
