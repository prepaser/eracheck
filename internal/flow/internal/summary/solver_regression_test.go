package summary

import (
	"fmt"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func solveSummaryLegacyFixture(
	lines []string,
	functions map[string]flowir.Function,
	globals map[string]flowir.GlobalDecl,
	calls []flowcall.Call,
	forms []flowcall.FormRef,
	previous map[string]flowcall.Summary,
	changed map[string]bool,
) map[string]flowcall.Summary {
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, globals).WithPlans(plans)
	available := make(map[string]bool, len(functions))
	for name, function := range functions {
		available[name] = function.Definite
	}
	return base.Solve(bodies, globals, calls, nil, forms, nil, FunctionSummarySolveOptions{
		Available: available, Previous: previous, Changed: changed,
	})
}

func solveSummaryTerminationFixture(lines []string, functions map[string]flowir.Function, calls []flowcall.Call) map[string]flowcall.Summary {
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, nil).WithPlans(plans)
	prepared := base.Prepare(nil, functionSummaryPreparationInput{calls: calls})
	invocations := ResolvedSummaryInvocations(calls, nil, prepared.summaries)
	solver := newFunctionSummarySCCSolver(functionSummarySolverInput{
		config: plans, bodies: bodies, contexts: base.contexts, summaries: prepared.summaries,
		graph: prepared.graph, invocations: invocations,
	})
	for _, component := range prepared.components {
		solver.InitializeComponentCandidates(component)
		componentPlans := solver.BuildComponentPlans(component)
		callers := solver.ComponentCallers(component, componentPlans, func() map[string]bool {
			members := make(map[string]bool, len(component))
			for _, name := range component {
				members[name] = true
			}
			return members
		}())
		solver.SolveComponentFixedPoint(component, componentPlans, callers)
		solver.FinishComponent(component)
	}
	return solver.summaries
}

func summaryCall(owner, target string, line int, args ...string) flowcall.Call {
	return flowcall.Call{
		Fn: owner, Target: target, Op: "CALL", At: flowir.Location{File: "test.erb", Line: line, Column: 1},
		Args: args, Actuals: floweval.TypedActualsIn(nil, args), Source: true,
		TargetDefined: true, TargetDefinite: true,
	}
}

func TestFunctionSummariesPropagateGlobalAndRefEffectsThroughSCC(t *testing.T) {
	lines := []string{
		"@A(ARG)", "CALL B(ARG)", "CALL C()",
		"@B(ARG)", "ARG = 1",
		"@C", "CALL D()",
		"@D", "GLOBAL = 1", "CALL C()",
	}
	functions := map[string]flowir.Function{
		"A": {Name: "A", Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{true}},
		"B": {Name: "B", Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{true}},
		"C": {Name: "C", Definite: true}, "D": {Name: "D", Definite: true},
	}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	calls := []flowcall.Call{summaryCall("A", "B", 2, "ARG"), summaryCall("A", "C", 3), summaryCall("C", "D", 6), summaryCall("D", "C", 9)}
	summaries := solveSummaryLegacyFixture(lines, functions, globals, calls, nil, nil, nil)
	if !summaries["B"].RefParams[0] || !summaries["A"].RefParams[0] {
		t.Fatalf("REF effects were not propagated: %#v", summaries)
	}
	for _, name := range []string{"A", "C", "D"} {
		if !summaries[name].Globals["GLOBAL"] {
			t.Fatalf("%s did not inherit recursive global effect: %#v", name, summaries[name])
		}
	}
}

func TestFunctionLocalReturnPlansUseSourceExpressions(t *testing.T) {
	lines := []string{"@VALUE(ARG)", "#FUNCTION", "RETURNF ARG + ABS(1)", "@UNSAFE", "#FUNCTION", `RETURNF DT_CREATE("d")`}
	functions := map[string]flowir.Function{
		"VALUE":  {Name: "VALUE", Definite: true, Expression: true, ParamNames: []string{"ARG"}, ParamStrings: []bool{false}},
		"UNSAFE": {Name: "UNSAFE", Definite: true, Expression: true},
	}
	bodies := summaryTestBodies("test.erb", lines, functions)
	for name, want := range map[string]struct {
		call   string
		unsafe bool
	}{
		"VALUE":  {call: "ABS"},
		"UNSAFE": {call: "DT_CREATE", unsafe: true},
	} {
		_, plan := flowcfg.FunctionCFGNodesWithReturnPlanInto(bodies[name], functions[name], "", nil, true)
		if plan.LiteralInvalid || len(plan.LiteralReturns) != 1 || !plan.ParameterShape || !plan.PureShape {
			t.Fatalf("%s return plan = %#v", name, plan)
		}
		if len(plan.Calls) != 1 || plan.Calls[0] != want.call || plan.DirectUnsafe != want.unsafe {
			t.Fatalf("%s calls=%v unsafe=%t, want %s/%t", name, plan.Calls, plan.DirectUnsafe, want.call, want.unsafe)
		}
		ref := plan.LiteralReturns[0]
		if name == "VALUE" {
			state := floweval.MapStateAccess(flowvalue.Env{"ARG": flowvalue.Constant(3)})
			if got := floweval.EvalAbstractReaderID(ref.Arena, ref.ID, state); !got.IsConstant() || got.Min != 4 {
				t.Fatalf("return expression = %#v, want 4", got)
			}
		} else {
			node := ref.Arena.NodeAt(ref.ID)
			if node.Kind != model.ExprCall || node.Count != 1 || ref.Arena.SymbolValue(node.Symbol()) != "DT_CREATE" {
				t.Fatalf("unsafe return expression = %#v", node)
			}
			argument := ref.Arena.NodeAt(ref.Arena.ArgumentAt(int(node.Left)))
			if argument.Kind != model.ExprString || ref.Arena.SymbolValue(argument.Symbol()) != "d" {
				t.Fatalf("unsafe call argument = %#v", argument)
			}
		}
	}
}

func TestFunctionSummariesPreserveRefElementEffectsThroughSCC(t *testing.T) {
	lines := []string{"@A(ARG)", "CALL B(ARG)", "@B(ARG)", "ARG:1 = 1", "CALL A(ARG)"}
	functions := map[string]flowir.Function{
		"A": {Name: "A", Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{true}},
		"B": {Name: "B", Definite: true, ParamNames: []string{"ARG"}, ParamTargets: []string{"ARG"}, ParamRefs: []bool{true}},
	}
	calls := []flowcall.Call{summaryCall("A", "B", 2, "ARG"), summaryCall("B", "A", 5, "ARG")}
	summaries := solveSummaryLegacyFixture(lines, functions, nil, calls, nil, nil, nil)
	for _, name := range []string{"A", "B"} {
		if !summaries[name].RefElements[0][":1"] || summaries[name].RefWhole[0] {
			t.Fatalf("%s REF element effect was widened: %#v", name, summaries[name])
		}
	}
}

func TestFunctionSummariesKeepLocalWritesLocalAndDynamicCallsUnknown(t *testing.T) {
	lines := []string{"@F", "#DIM LOCALVAR", "LOCALVAR = 1"}
	functions := map[string]flowir.Function{"F": {Name: "F", Definite: true}}
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, nil).WithPlans(plans)
	base.contexts["F"] = summaryContext{function: functions["F"], locals: map[string]bool{"LOCALVAR": true}}
	summaries := base.Solve(bodies, nil, nil, nil, []flowcall.FormRef{{Fn: "F", Prefix: "DYNAMIC"}}, nil, FunctionSummarySolveOptions{Available: map[string]bool{"F": true}})
	if summaries["F"].Globals["LOCALVAR"] || !flowcall.SummaryUnknown(summaries["F"]) {
		t.Fatalf("summary = %#v", summaries["F"])
	}
}

func TestFunctionSummaryBaseCanBeReusedAcrossFormIterations(t *testing.T) {
	lines := []string{"@CALLER", "CALL CALLEE()", "@CALLEE", "GLOBAL = 1"}
	functions := map[string]flowir.Function{"CALLER": {Name: "CALLER", Definite: true}, "CALLEE": {Name: "CALLEE", Definite: true}}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, globals).WithPlans(plans)
	options := FunctionSummarySolveOptions{Available: map[string]bool{"CALLER": true, "CALLEE": true}}
	withCall := base.Solve(bodies, globals, []flowcall.Call{summaryCall("CALLER", "CALLEE", 2)}, nil, nil, nil, options)
	withoutCall := base.Solve(bodies, globals, nil, nil, nil, nil, options)
	if !withCall["CALLER"].Globals["GLOBAL"] || withoutCall["CALLER"].Globals["GLOBAL"] {
		t.Fatalf("base leaked a transitive effect: with=%#v without=%#v", withCall, withoutCall)
	}
}

func TestFunctionSummaryArrayCopyTargets(t *testing.T) {
	for _, test := range []struct {
		name, destination string
		dynamic           bool
	}{
		{name: "literal", destination: `"USER_DST"`},
		{name: "dynamic", destination: "USER_NAME", dynamic: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []string{"@COPY", "#DIMS USER_NAME", "USER_NAME = USER_DST", `ARRAYCOPY "USER_SRC", ` + test.destination, "RETURN"}
			functions := map[string]flowir.Function{"COPY": {Name: "COPY", Definite: true}}
			globals := map[string]flowir.GlobalDecl{
				"USER_SRC": {Known: true, Count: 1, Decl: flowir.LocalDecl{Dims: []int{2}, TypeKnown: true}, Evidence: []flowir.GlobalDeclEvidence{{At: flowir.Location{File: "global.erh", Line: 1, Column: 1}, Source: "#DIM USER_SRC,2"}}},
				"USER_DST": {Known: true, Count: 1, Decl: flowir.LocalDecl{Dims: []int{2}, TypeKnown: true}, Evidence: []flowir.GlobalDeclEvidence{{At: flowir.Location{File: "global.erh", Line: 2, Column: 1}, Source: "#DIM USER_DST,2"}}},
			}
			summaries := solveSummaryLegacyFixture(lines, functions, globals, nil, nil, nil, nil)
			got := summaries["COPY"]
			if test.dynamic {
				want := flowcall.UnknownWriteGlobals | flowcall.UnknownWriteReferences | flowcall.UnknownWriteArrayElements
				if got.UnknownWrites&want != want {
					t.Fatalf("dynamic destination did not widen writes: %#v", got)
				}
			} else if got.UnknownWrites != 0 || !got.Globals["USER_DST"] {
				t.Fatalf("literal destination did not retain its exact target: %#v", got)
			}
		})
	}
}

func TestFunctionSummaryRecomputesResolvedFormCallersOnly(t *testing.T) {
	lines := []string{"@CALLER", `CALLFORM "CALLEE"`, "@CALLEE", "GLOBAL = 1"}
	functions := map[string]flowir.Function{"CALLER": {Name: "CALLER", Definite: true}, "CALLEE": {Name: "CALLEE", Definite: true}}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	formAt := flowir.Location{File: "test.erb", Line: 2, Column: 1}
	forms := []flowcall.FormRef{{Fn: "CALLER", At: formAt}}
	first := solveSummaryLegacyFixture(lines, functions, globals, nil, forms, nil, nil)
	calls := []flowcall.Call{summaryCall("CALLER", "CALLEE", 2)}
	incremental := solveSummaryLegacyFixture(lines, functions, globals, calls, forms, first, map[string]bool{"CALLER": true})
	full := solveSummaryLegacyFixture(lines, functions, globals, calls, forms, nil, nil)
	if flowcall.SummaryUnknown(incremental["CALLER"]) || !incremental["CALLER"].Globals["GLOBAL"] {
		t.Fatalf("incremental summary = %#v", incremental["CALLER"])
	}
	if flowcall.SummaryUnknown(incremental["CALLER"]) != flowcall.SummaryUnknown(full["CALLER"]) ||
		incremental["CALLER"].Globals["GLOBAL"] != full["CALLER"].Globals["GLOBAL"] {
		t.Fatalf("incremental=%#v full=%#v", incremental["CALLER"], full["CALLER"])
	}
}

func TestIncrementalSummaryKeepsUnaffectedReturnFacts(t *testing.T) {
	lines := []string{"@CALLER", `CALLFORM "RET"`, "@RET", "#FUNCTION", "RETURNF 0"}
	functions := map[string]flowir.Function{
		"CALLER": {Name: "CALLER", Definite: true}, "RET": {Name: "RET", Definite: true, Expression: true},
	}
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, nil).WithPlans(plans)
	available := map[string]bool{"CALLER": true, "RET": true}
	forms := []flowcall.FormRef{{Fn: "CALLER", At: flowir.Location{File: "test.erb", Line: 2, Column: 1}}}
	first := base.Solve(bodies, nil, nil, nil, forms, nil, FunctionSummarySolveOptions{Available: available})
	second := base.Solve(bodies, nil, []flowcall.Call{summaryCall("CALLER", "RET", 2)}, nil, forms, nil, FunctionSummarySolveOptions{Available: available, Previous: first, Changed: map[string]bool{"CALLER": true}})
	value := second["RET"].ReturnValue
	if !value.IsConstant() || value.Min != 0 {
		t.Fatalf("RET return = %#v", value)
	}
}

func TestNewCallOwnersUsesFunctionNamePolicy(t *testing.T) {
	calls := []flowcall.Call{{Fn: "f", At: flowir.Location{Line: 1}}, {Fn: "F", At: flowir.Location{Line: 2}}}
	fold := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
	if owners := floweval.SummaryDeadAnalysisOwners(nil, calls, nil, nil, nil, fold); len(owners) != 1 || !owners["F"] {
		t.Fatalf("folded owners = %#v", owners)
	}
	exact := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact, Configured: true}
	if owners := floweval.SummaryDeadAnalysisOwners(nil, calls, nil, nil, nil, exact); len(owners) != 2 || !owners["f"] || !owners["F"] {
		t.Fatalf("exact owners = %#v", owners)
	}
	if owners := floweval.SummaryDeadAnalysisOwners(nil, calls, nil, nil, nil); len(owners) != 1 || !owners["F"] {
		t.Fatalf("default owners = %#v", owners)
	}
}

func TestReturnFormalDependenciesTrackOnlyReferencedParameters(t *testing.T) {
	operand := flowir.NewOperandIRIn(nil, "ARG + THIRD")
	bits := floweval.ReturnFormalDependenciesWithRefs(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, []string{"ARG", "UNUSED", "THIRD"}, nil)
	if len(bits) != 1 || bits[0] != 0b101 {
		t.Fatalf("formal dependencies = %#v", bits)
	}
}

func TestSummaryInvocationParsesActualsOnce(t *testing.T) {
	invocation := flowcall.InvocationWithActuals("TARGET", []string{"VALUES:1", "OTHER"}, floweval.TypedActualsIn(nil, []string{"VALUES:1", "OTHER"}), false, false)
	first, firstOK := invocation.Actual(0)
	second, secondOK := invocation.Actual(1)
	if !firstOK || !secondOK || first.Name != "VALUES" || first.Kind != model.ActualElement || second.Name != "OTHER" {
		t.Fatalf("actuals = %#v, %#v", first, second)
	}
	if got := testing.AllocsPerRun(1000, func() { _, _ = invocation.Actual(0) }); got != 0 {
		t.Fatalf("typed actual lookup allocated %.2f times", got)
	}
}

func TestFunctionTerminationCycleProperty(t *testing.T) {
	for size := 1; size <= 5; size++ {
		for returnMask := 0; returnMask < 1<<size; returnMask++ {
			lines, functions, calls := summaryTerminationCycle(size, returnMask)
			summaries := solveSummaryTerminationFixture(lines, functions, calls)
			wantNonReturning := returnMask == 0
			for name, summary := range summaries {
				if summary.MayReturn == wantNonReturning {
					t.Fatalf("size=%d mask=%b %s mayReturn=%t, want %t", size, returnMask, name, summary.MayReturn, !wantNonReturning)
				}
			}
		}
	}
}

func summaryTerminationCycle(size, returnMask int) ([]string, map[string]flowir.Function, []flowcall.Call) {
	var lines []string
	functions := map[string]flowir.Function{}
	var calls []flowcall.Call
	for index := 0; index < size; index++ {
		name, next := fmt.Sprintf("F%d", index), fmt.Sprintf("F%d", (index+1)%size)
		lines = append(lines, "@"+name)
		if returnMask&(1<<index) != 0 {
			lines = append(lines, "IF ARG", "RETURN", "ENDIF")
		}
		callLine := len(lines) + 1
		lines = append(lines, "CALL "+next+"()")
		functions[name] = flowir.Function{Name: name, Definite: true}
		calls = append(calls, summaryCall(name, next, callLine))
	}
	return lines, functions, calls
}

func TestFunctionTerminationUsesSCCGreatestFixedPoint(t *testing.T) {
	lines := []string{"@STOP", "QUIT", "@WRAP", "CALL STOP()", "RETURN", "@A", "CALL B()", "@B", "CALL A()", "@BASE(ARG)", "IF ARG", "RETURN", "ENDIF", "CALL BASE(ARG)"}
	functions := map[string]flowir.Function{
		"STOP": {Name: "STOP", Definite: true}, "WRAP": {Name: "WRAP", Definite: true},
		"A": {Name: "A", Definite: true}, "B": {Name: "B", Definite: true},
		"BASE": {Name: "BASE", Definite: true, ParamNames: []string{"ARG"}},
	}
	calls := []flowcall.Call{summaryCall("WRAP", "STOP", 4), summaryCall("A", "B", 7), summaryCall("B", "A", 9), summaryCall("BASE", "BASE", 14)}
	summaries := solveSummaryTerminationFixture(lines, functions, calls)
	for _, name := range []string{"STOP", "WRAP", "A", "B"} {
		if summaries[name].MayReturn {
			t.Errorf("%s should be non-returning: %#v", name, summaries[name])
		}
	}
	if !summaries["BASE"].MayReturn {
		t.Fatalf("BASE has no reachable return: %#v", summaries["BASE"])
	}
}
