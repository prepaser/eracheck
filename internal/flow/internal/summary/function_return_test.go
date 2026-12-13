package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSummaryReturnHullKeepsNeutralBranchWhenStatePrunesIt(t *testing.T) {
	lines := []string{"@F(ARG)", "#FUNCTION", "LOCAL = 0", "IF LOCAL != 0", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"}
	function := flowir.Function{Name: "F", Expression: true, Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{true}}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": function})["F"]
	context := summaryContext{function: function}
	plan := buildSolverFunctionSemanticPlanIn(body, flowcall.StructuredReturnCFG, context, solverFunctionPlanOptions{
		engine: "common", build: functionPlanBuildOptions{available: map[string]bool{"F": true}},
	})
	if got := len(plan.returnPlan.Structured.Returns); got != 2 {
		t.Fatalf("neutral reachable returns = %d, want 2", got)
	}
	foundIf := false
	for at, node := range plan.flow.Nodes[:len(plan.flow.Nodes)-1] {
		if plan.source.Line(int(node.Source)).Statement().Command != "IF" {
			continue
		}
		foundIf = true
		feasible := 0
		for edge := 0; edge < plan.flow.Edges[at].Len(); edge++ {
			next := plan.flow.Edges[at].At(edge)
			if _, ok := refineSummaryEdge(plan.flow, plan.source, at, next, flowvalue.Env{"LOCAL": flowvalue.Constant(0)}); ok {
				feasible++
			}
		}
		if feasible != 1 {
			t.Fatalf("constant IF retained %d successors, want 1", feasible)
		}
		break
	}
	if !foundIf {
		t.Fatal("compiled flow lost IF node")
	}
	result := executeFunctionSemanticPlan(plan, context, functionPlanExecution{
		effects:      map[string]flowcall.Summary{"F": {RefWhole: map[int]bool{0: true}}},
		nonReturning: func(string) bool { return false },
		pure:         func(bool, string) bool { return false },
	})
	want := flowvalue.JoinValue(flowvalue.Constant(1), flowvalue.Constant(2))
	if !result.returns.hasReturn || result.returns.returnValue.Kind != want.Kind ||
		result.returns.returnValue.Min != want.Min || result.returns.returnValue.Max != want.Max {
		t.Fatalf("return hull = %#v, want neutral-branch join %#v", result.returns, want)
	}
}

func TestSummaryReturnUsesAssignedLocalState(t *testing.T) {
	lines := []string{"@F(ARG)", "#FUNCTION", "#DIM DYNAMIC RETVAL", "IF ARG == 0", "RETVAL = 7", "ELSE", "RETVAL = 9", "ENDIF", "RETURNF RETVAL"}
	function := flowir.Function{Name: "F", Expression: true, Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{false}}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": function})["F"]
	context := summaryContext{function: function, locals: map[string]bool{"ARG": true, "RETVAL": true}}
	plan := buildSolverFunctionSemanticPlanIn(body, flowcall.StructuredReturnCFG, context, solverFunctionPlanOptions{
		engine: "common", build: functionPlanBuildOptions{available: map[string]bool{"F": true}},
	})
	if !plan.returnStateRequired {
		t.Fatal("local-dependent return did not request state propagation")
	}
	result := executeFunctionSemanticPlan(plan, context, functionPlanExecution{
		locals:       context.locals,
		effects:      map[string]flowcall.Summary{"F": {}},
		nonReturning: func(string) bool { return false },
		pure:         func(bool, string) bool { return false },
	})
	want := flowvalue.JoinValue(flowvalue.Constant(7), flowvalue.Constant(9))
	if !result.returns.hasReturn || result.returns.returnValue.Kind != want.Kind ||
		result.returns.returnValue.Min != want.Min || result.returns.returnValue.Max != want.Max {
		t.Fatalf("assigned local return = %#v, want %#v", result.returns, want)
	}
}
