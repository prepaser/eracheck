package summary

import (
	"reflect"
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSummaryFactFlowMapParity(t *testing.T) {
	bodies := []string{
		"GLOBAL = 1\nRETURN",
		"IF ARG\nGLOBAL = 2\nELSE\nGLOBAL = 5\nENDIF\nRETURN",
		"GLOBAL = 0\nREPEAT 4\nGLOBAL += 1\nREND\nRETURN",
		"IF ARG\nRETURNF GLOBAL\nENDIF\nGLOBAL = 9\nRETURNF GLOBAL",
		"GLOBAL = 2\nFOR LOCAL, 0, 4\nGLOBAL += LOCAL\nNEXT\nRETURNF GLOBAL",
	}
	for _, text := range bodies {
		t.Run(strings.ReplaceAll(text, "\n", "/"), func(t *testing.T) {
			lines := append([]string{"@F", "#FUNCTION"}, strings.Split(text, "\n")...)
			f := flowir.Function{Name: "F", Expression: true, Definite: true}
			body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": f})["F"]
			context := summaryContext{function: f}
			plan := buildSolverFunctionSemanticPlanIn(body, flowcall.StructuredReturnCFG, context, solverFunctionPlanOptions{engine: "common", build: functionPlanBuildOptions{available: map[string]bool{"F": true}}})
			plan.returnStateRequired = true
			makeExecution := func() *summaryFlowExecution {
				return &summaryFlowExecution{flow: plan.flow, source: plan.source, semanticPlan: plan, function: f, targets: summaryPostValueTargets{globals: map[string]bool{"GLOBAL": true}}, effects: map[string]flowcall.Summary{}, nonReturning: func(string) bool { return false }, pure: func(bool, string) bool { return false }, initial: flowvalue.Env{"ARG": flowvalue.Interval(0, 1)}}
			}
			old := &summaryMapExecution{summaryFlowExecution: makeExecution()}
			old.states = make([]flowvalue.Env, len(plan.flow.Nodes))
			old.terminal = map[int]flowvalue.Env{}
			old.states[0] = flowvalue.CloneEnv(old.initial)
			old.work = append(old.work, 0)
			for len(old.work) > 0 {
				at := old.work[len(old.work)-1]
				old.work = old.work[:len(old.work)-1]
				old.Process(at)
			}
			old.CollectStableFlowReturnValues()
			old.CollectPostValues()
			old.CollectFunctionReturnTransfer()
			got := makeExecution().runFacts()
			if !reflect.DeepEqual(got, old.result) {
				t.Fatalf("fact flow = %#v\nmap flow = %#v", got, old.result)
			}
		})
	}
}

func executeSummaryFact(e *summaryFlowExecution, at int, node flowcall.SummaryControlFlowNode, in flowvalue.Env) (flowvalue.Env, execution.Outcome) {
	interner := flowstate.NewFactInterner()
	interner.NamePolicy = e.semanticPlan.source.NamePolicy
	state := flowstate.FactStateFromEnv(interner, in, flowstate.FactState{})
	out, outcome := e.executeFactAt(at, node, state, interner)
	return out.Materialize(interner), outcome
}
