package summary

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSummaryEffectCacheInvalidatesOnlyChangedCallee(t *testing.T) {
	cache := newSummaryEffectCache(map[string]flowcall.Summary{"OWNER": {}, "FIRST": {}, "SECOND": {}})
	if !cache.NeedsMerge("OWNER", 0, "FIRST") || !cache.NeedsMerge("OWNER", 1, "SECOND") {
		t.Fatal("initial call sites must be merged")
	}
	if cache.NeedsMerge("OWNER", 0, "FIRST") || cache.NeedsMerge("OWNER", 1, "SECOND") {
		t.Fatal("unchanged callees must not be merged again")
	}
	cache.Bump("FIRST")
	if !cache.NeedsMerge("OWNER", 0, "FIRST") || cache.NeedsMerge("OWNER", 1, "SECOND") {
		t.Fatal("only changed callee should invalidate")
	}
}

func TestSummaryEffectCacheKeepsDistinctCallSites(t *testing.T) {
	cache := newSummaryEffectCache(map[string]flowcall.Summary{"OWNER": {}, "CALLEE": {}})
	if !cache.NeedsMerge("OWNER", 0, "CALLEE") || !cache.NeedsMerge("OWNER", 1, "CALLEE") {
		t.Fatal("each call site must be prepared independently")
	}
	if cache.NeedsMerge("OWNER", 0, "CALLEE") || cache.NeedsMerge("OWNER", 1, "CALLEE") {
		t.Fatal("cached call sites must remain distinct")
	}
}

func TestSummaryEffectCacheInvalidatesCallTargetReplacement(t *testing.T) {
	cache := newSummaryEffectCache(map[string]flowcall.Summary{"OWNER": {}, "FIRST": {}, "SECOND": {}})
	if !cache.NeedsMerge("OWNER", 0, "FIRST") || !cache.NeedsMerge("OWNER", 0, "SECOND") {
		t.Fatal("target replacement must be merged")
	}
}

func TestSummaryEffectMergeSkipsStableCallSite(t *testing.T) {
	metrics := &flowreport.Metrics{}
	solver := newFunctionSummarySCCSolver(functionSummarySolverInput{
		summaries: map[string]flowcall.Summary{"OWNER": {}, "CALLEE": {Effects: contracts.EffectEngine}},
		graph:     map[string][]flowcall.SummaryInvocation{"OWNER": {{Target: "CALLEE"}}}, metrics: metrics,
	})
	solver.candidates["OWNER"] = &functionSummaryCandidate{}
	plan := functionSemanticPlan{}
	if solver.MergePlanEffects("OWNER", plan) != summaryEffectsChanged || solver.MergePlanEffects("OWNER", plan) != 0 {
		t.Fatal("stable callee should merge once")
	}
	if metrics.SummaryEffectMerges != 1 || metrics.SummaryEffectMergeSkips != 1 {
		t.Fatalf("effect merge metrics = %+v", metrics)
	}
}

type summaryEffectSurface struct {
	globals, globalElements map[string]bool
	refParams, refWhole     map[int]bool
	refElements             map[int]map[string]bool
	effects                 contracts.EffectMask
	unknownEffects          contracts.EffectMask
	unknownWrites           flowcall.UnknownWriteMask
}

func summaryEffectSurfaceOf(summary flowcall.Summary) summaryEffectSurface {
	return summaryEffectSurface{
		globals: cloneStringSet(summary.Globals), globalElements: cloneStringSet(summary.GlobalElements),
		refParams: cloneIntSet(summary.RefParams), refWhole: cloneIntSet(summary.RefWhole), refElements: cloneNestedSet(summary.RefElements),
		effects: summary.Effects, unknownEffects: summary.UnknownEffects, unknownWrites: summary.UnknownWrites,
	}
}

func legacyMergeSummaryEffects(solver *functionSummarySCCSolver, owner string) {
	current := solver.summaries[owner]
	for _, invocation := range solver.graph[owner] {
		mergeInvocationEffects(&current, solver.summaries[invocation.Target], invocation, solver.contexts[owner], solver.globals)
	}
	solver.summaries[owner] = current
}

func newSummaryEffectBenchmarkSolver() (*functionSummarySCCSolver, functionSemanticPlan) {
	return newFunctionSummarySCCSolver(functionSummarySolverInput{
		summaries: map[string]flowcall.Summary{
			"OWNER": {}, "CALLEE": {RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":1": true, ":2": true}}, Effects: contracts.EffectEngine},
		},
		contexts: map[string]summaryContext{"OWNER": {function: flowir.Function{ParamNames: []string{"DEST"}, ParamRefs: []bool{true}}}},
		globals:  map[string]flowir.GlobalDecl{},
		graph:    map[string][]flowcall.SummaryInvocation{"OWNER": {{Target: "CALLEE", Actuals: []flowir.ActualIR{{Value: model.ActualOperand{Kind: model.ActualElement, Name: "DEST", Suffix: ":7", Exact: true}, Parsed: true}}}}},
	}), functionSemanticPlan{}
}

func TestSummaryEffectCacheMatchesLegacyAcrossFootprintChanges(t *testing.T) {
	cached, plan := newSummaryEffectBenchmarkSolver()
	legacy, _ := newSummaryEffectBenchmarkSolver()
	cached.candidates["OWNER"] = &functionSummaryCandidate{}
	for _, suffixes := range [][]string{{":1", ":2"}, {":1"}, {":2"}, {":2"}, {":3"}, {":1"}} {
		for _, solver := range []*functionSummarySCCSolver{cached, legacy} {
			summary := solver.summaries["CALLEE"]
			summary.RefElements = map[int]map[string]bool{0: {}}
			for _, suffix := range suffixes {
				summary.RefElements[0][suffix] = true
			}
			solver.summaries["CALLEE"] = summary
		}
		cached.effectCache.Bump("CALLEE")
		for range 2 {
			cached.MergePlanEffects("OWNER", plan)
			legacyMergeSummaryEffects(legacy, "OWNER")
			if got, want := summaryEffectSurfaceOf(cached.summaries["OWNER"]), summaryEffectSurfaceOf(legacy.summaries["OWNER"]); !reflect.DeepEqual(got, want) {
				t.Fatalf("changed footprint %v: %#v != %#v", suffixes, got, want)
			}
		}
	}
}

func TestSummaryEffectCacheTreatsNewTargetsAsUnmerged(t *testing.T) {
	cache := newSummaryEffectCache(nil)
	if !cache.NeedsMerge("OWNER", -1, "F") || !cache.NeedsMerge("OWNER", 0, "F") || cache.NeedsMerge("OWNER", 0, "F") {
		t.Fatal("unindexed or newly discovered target reused a merge")
	}
	var empty summaryEffectCache
	empty.Bump("F")
	if empty.generation["F"] != 1 {
		t.Fatal("first generation was not initialized")
	}
}

func BenchmarkSummaryEffectMergeCached(b *testing.B) {
	solver, plan := newSummaryEffectBenchmarkSolver()
	solver.candidates["OWNER"] = &functionSummaryCandidate{}
	b.ReportAllocs()
	for b.Loop() {
		solver.MergePlanEffects("OWNER", plan)
	}
}

func BenchmarkSummaryEffectMergeLegacy(b *testing.B) {
	solver, _ := newSummaryEffectBenchmarkSolver()
	b.ReportAllocs()
	for b.Loop() {
		legacyMergeSummaryEffects(solver, "OWNER")
	}
}
