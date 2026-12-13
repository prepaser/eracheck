package summary

import (
	"reflect"
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func postCachePlanFixture(padding int, body string, disabled bool) (*functionSummarySCCSolver, functionSemanticPlan) {
	lines := strings.Split("@F(ARG)\n#DIM REF ARG\n"+strings.Repeat("PRINTL padding\n", padding)+body, "\n")
	source := summaryTestSource("test.erb", lines)
	functions := map[string]flowir.Function{"F": {Name: "F", Definite: true, ParamNames: []string{"ARG"}, ParamRefs: []bool{true}}}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	bodies := map[string]flowir.Body{"F": {FunctionIR: flowir.FunctionIR{Name: "F", Declaration: 0, End: len(lines)}, Source: source}}
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, globals).WithPlans(plans)
	prepared := base.Prepare(globals, functionSummaryPreparationInput{})
	solver := newFunctionSummarySCCSolver(functionSummarySolverInput{
		config: plans, bodies: bodies, contexts: base.contexts, globals: globals,
		summaries: prepared.summaries, graph: prepared.graph,
		invocations: map[flowir.Location][]flowcall.SummaryInvocation{}, metrics: &flowreport.Metrics{},
	})
	solver.postCacheDisabled = disabled
	solver.InitializeComponentCandidates([]string{"F"})
	return solver, solver.BuildComponentPlans([]string{"F"})["F"]
}

func TestSummaryPostCacheUsesActualNodeThreshold(t *testing.T) {
	var small, exact *functionSummarySCCSolver
	var smallPlan, exactPlan functionSemanticPlan
	for padding := 0; padding < 96 && (small == nil || exact == nil); padding++ {
		solver, plan := postCachePlanFixture(padding, "GLOBAL = 1\nRETURN", false)
		switch len(plan.flow.Nodes) {
		case summaryPostCacheMinNodes - 1:
			small, smallPlan = solver, plan
		case summaryPostCacheMinNodes:
			exact, exactPlan = solver, plan
		}
	}
	if small == nil || exact == nil {
		t.Fatalf("could not construct threshold fixtures: small=%v exact=%v", small != nil, exact != nil)
	}
	small.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": smallPlan})
	if len(small.postCaches) != 0 || small.metrics.SummaryPostCacheExcludedSmall != 1 {
		t.Fatalf("31-node cache admission = caches=%d metrics=%+v", len(small.postCaches), small.metrics)
	}
	exact.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": exactPlan})
	if len(exact.postCaches) != 1 || exact.metrics.SummaryPostCacheEligible != 1 {
		t.Fatalf("32-node cache admission = caches=%d metrics=%+v", len(exact.postCaches), exact.metrics)
	}
}

func TestSummaryPostCacheParityAcrossPostShapes(t *testing.T) {
	bodies := []string{
		"FOR I, 0, 3\nGLOBAL += I\nNEXT\nRETURN",
		"IF TARGET\nRETURN\nENDIF\nGLOBAL = 4\nRETURN",
		"GLOBAL = 4",
		"ARG:0 = 7\nGLOBAL = 4\nRETURN",
		"DELALLCHARA\nADDVOIDCHARA\nRETURN",
		"MAP_CREATE \"cache-map\"\nMAP_RELEASE \"cache-map\"\nRETURN",
	}
	for _, body := range bodies {
		cached, components := postCacheFixture(body, false)
		uncached, otherComponents := postCacheFixture(body, true)
		cached.Solve(components)
		uncached.Solve(otherComponents)
		if !reflect.DeepEqual(cached.candidates, uncached.candidates) || !reflect.DeepEqual(cached.summaries, uncached.summaries) {
			t.Fatalf("%s: cached and uncached summaries differ", body)
		}
	}
}

func TestSummaryPostCacheDisabledAndExclusionMetrics(t *testing.T) {
	disabled, components := postCacheFixture("GLOBAL = 1\nRETURN", true)
	disabled.Solve(components)
	if disabled.metrics.SummaryPostCacheExcludedDisabled == 0 {
		t.Fatalf("disabled cache was not measured: %+v", disabled.metrics)
	}

	call, _ := postCachePlanFixture(40, "CALL UNKNOWN\nRETURN", false)
	call.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": call.BuildComponentPlans([]string{"F"})["F"]})
	if call.metrics.SummaryPostCacheExcludedCallFree == 0 && call.metrics.SummaryPostCacheExcludedReturnCalls == 0 {
		t.Fatalf("call exclusion was not measured: %+v", call.metrics)
	}
}

func TestSummaryPostCacheKeepsCachedPostMapsReadOnly(t *testing.T) {
	solver, _ := postCacheFixture("GLOBAL = 1\nRETURN", false)
	solver.InitializeComponentCandidates([]string{"F"})
	entry := &summaryPostCacheEntry{}
	cache := entry.ForGeneration(1)
	cache.result.post.refs = map[int]flowvalue.Value{0: flowvalue.Constant(1)}
	cache.result.post.refElements = map[int]map[string]flowvalue.Value{0: {":1": flowvalue.Constant(2)}}
	cache.ready = true
	snapshot := functionPostValues{
		refs:        map[int]flowvalue.Value{0: flowvalue.Constant(1)},
		refElements: map[int]map[string]flowvalue.Value{0: {":1": flowvalue.Constant(2)}},
	}
	for value := 3; value < 6; value++ {
		if solver.MergePostValues("F", cache.result.post) {
			solver.candidates["F"].refValues[0] = flowvalue.Constant(value)
			solver.candidates["F"].refElementValues[0][":1"] = flowvalue.Constant(value)
		}
	}
	if !reflect.DeepEqual(snapshot.refs, cache.result.post.refs) || !reflect.DeepEqual(snapshot.refElements, cache.result.post.refElements) {
		t.Fatalf("candidate post merge mutated cached maps: snapshot=%+v cached=%+v", snapshot, cache.result.post)
	}
	if entry.ForGeneration(2).ready {
		t.Fatal("generation change retained cached post result")
	}
}

func TestSummaryPostCacheReevaluatesReturnFields(t *testing.T) {
	solver, plan := postCachePlanFixture(40, "RETURNF ARG", false)
	state := solver.candidates["F"]
	execution := solver.PlanExecution(state, solver.ComponentNonReturning)
	entry := &summaryPostCacheEntry{}
	execution.postCache = entry.ForGeneration(1)
	execution.returnState = semanticReturnState{
		hasReturn: true, returnValue: flowvalue.Constant(1), canonicalReturn: flowvalue.Constant(1),
	}
	first := executeFunctionSemanticPlan(plan, solver.contexts["F"], execution)
	execution.returnState.returnValue = flowvalue.Constant(2)
	second := executeFunctionSemanticPlan(plan, solver.contexts["F"], execution)
	if first.returns.returnValue == second.returns.returnValue {
		t.Fatalf("return transfer was served from post cache: first=%+v second=%+v", first.returns, second.returns)
	}
	if !entry.cache.ready {
		t.Fatal("post cache was not populated")
	}
}
