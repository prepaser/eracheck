package summary

import (
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	"reflect"
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func BenchmarkSummaryCostRepresentative(b *testing.B) {
	cases := []struct {
		name    string
		padding int
		body    string
	}{
		{name: "small-leaf", padding: 0, body: "GLOBAL = 1\nRETURN"},
		{name: "large-leaf", padding: 256, body: "GLOBAL = 1\nRETURN"},
		{name: "unresolved-call", padding: 256, body: "CALL UNKNOWN\nRETURN"},
		{name: "recursive", padding: 256, body: "CALL F\nRETURN"},
	}
	for _, test := range cases {
		for _, disabled := range []bool{false, true} {
			name := test.name + "/cached"
			if disabled {
				name = test.name + "/disabled"
			}
			b.Run(name, func(b *testing.B) {
				solver, plan := postCachePlanFixture(test.padding, test.body, disabled)
				assertSummaryCostPlanParity(b, test.padding, test.body)
				plan.costCallBearing = summaryCostBenchmarkCallBearing(solver, plan)
				solver.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": plan})
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					if entry := solver.postCaches["F"]; entry != nil {
						entry.cache.ready = false
					}
					solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
					solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
				}
				b.ReportMetric(float64(solver.metrics.SummaryPostPropagations)/float64(b.N), "summary-post-propagations/op")
				b.ReportMetric(float64(solver.metrics.SummaryPostCacheHits)/float64(b.N), "summary-post-cache-hits/op")
				b.ReportMetric(float64(solver.metrics.SummaryTransfers)/float64(b.N), "summary-transfers/op")
				b.ReportMetric(float64(len(plan.flow.Nodes)), "summary-nodes/op")
			})
		}
	}
	for _, disabled := range []bool{false, true} {
		name := "resolved-call/cached"
		if disabled {
			name = "resolved-call/disabled"
		}
		b.Run(name, func(b *testing.B) {
			assertSummaryCostBenchmarkParity(b)
			solver, plan, _ := resolvedStaticCallPlanFixture(disabled)
			solver.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": plan})
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if entry := solver.postCaches["F"]; entry != nil {
					entry.cache.ready = false
				}
				solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
				solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
			}
			b.ReportMetric(float64(solver.metrics.SummaryPostPropagations)/float64(b.N), "summary-post-propagations/op")
			b.ReportMetric(float64(solver.metrics.SummaryPostCacheHits)/float64(b.N), "summary-post-cache-hits/op")
			b.ReportMetric(float64(solver.metrics.SummaryTransfers)/float64(b.N), "summary-transfers/op")
			b.ReportMetric(float64(len(plan.flow.Nodes)), "summary-nodes/op")
		})
	}
}

func BenchmarkSummaryCostTimingRepresentative(b *testing.B) {
	cases := []struct {
		name    string
		padding int
		body    string
	}{
		{name: "small-leaf", padding: 0, body: "GLOBAL = 1\nRETURN"},
		{name: "large-leaf", padding: 256, body: "GLOBAL = 1\nRETURN"},
		{name: "unresolved-call", padding: 256, body: "CALL UNKNOWN\nRETURN"},
		{name: "recursive", padding: 256, body: "CALL F\nRETURN"},
	}
	for _, test := range cases {
		b.Run(test.name, func(b *testing.B) {
			solver, plan := postCachePlanFixture(test.padding, test.body, false)
			plan.costCallBearing = summaryCostBenchmarkCallBearing(solver, plan)
			solver.metrics.EnableSummaryCostTiming()
			solver.metrics.BeginSummaryCostComponent([]string{"BENCH-" + test.name})
			solver.PreparePostCaches([]string{"F"}, map[string]functionSemanticPlan{"F": plan})
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if entry := solver.postCaches["F"]; entry != nil {
					entry.cache.ready = false
				}
				solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
				solver.TransferSummaryPlan("F", plan, solver.ComponentNonReturning)
			}
			b.StopTimer()
			solver.metrics.FinishSummaryCostComponent()
			b.ReportMetric(float64(summaryMetricValue(solver.metrics, "summary-cost-"+summaryCostBucketNameForNodes(len(plan.flow.Nodes))+"-"+summaryCostClassNameForPlan(plan)+"-effects-ns/op"))/float64(b.N), "summary-effects-ns/op")
			b.ReportMetric(float64(summaryMetricValue(solver.metrics, "summary-cost-"+summaryCostBucketNameForNodes(len(plan.flow.Nodes))+"-"+summaryCostClassNameForPlan(plan)+"-returns-ns/op"))/float64(b.N), "summary-returns-ns/op")
			b.ReportMetric(float64(summaryMetricValue(solver.metrics, "summary-cost-"+summaryCostBucketNameForNodes(len(plan.flow.Nodes))+"-"+summaryCostClassNameForPlan(plan)+"-post-ns/op"))/float64(b.N), "summary-post-ns/op")
		})
	}
}

func BenchmarkSummaryFlowScratch(b *testing.B) {
	cases := []struct {
		name  string
		nodes int
		shape string
	}{
		{name: "small", nodes: 8, shape: "linear"},
		{name: "large", nodes: 256, shape: "linear"},
		{name: "branch", nodes: 64, shape: "branch"},
		{name: "cycle", nodes: 64, shape: "cycle"},
	}
	for _, test := range cases {
		flow := summaryFlowScratchBenchmarkFlow(test.nodes, test.shape)
		assertSummaryFlowScratchParity(b, flow)
		b.Run(test.name+"/allocating", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_ = summaryFlowMayReturn(flow, flowir.Source{}, nil, func(string) bool { return false })
			}
		})
		b.Run(test.name+"/scratch", func(b *testing.B) {
			var scratch summaryFlowMayReturnScratch
			_ = summaryFlowMayReturnWithScratch(flow, flowir.Source{}, nil, func(string) bool { return false }, &scratch)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_ = summaryFlowMayReturnWithScratch(flow, flowir.Source{}, nil, func(string) bool { return false }, &scratch)
			}
		})
	}
}

func summaryCostBenchmarkCallBearing(solver *functionSummarySCCSolver, plan functionSemanticPlan) bool {
	return len(solver.graph["F"]) != 0 || len(plan.returnPlan.AllCalls) != 0 || !callFreeSummaryPlan(plan, solver.invocations)
}

func assertSummaryCostPlanParity(b testing.TB, padding int, body string) {
	b.Helper()
	cached, _ := postCachePlanFixture(padding, body, false)
	uncached, _ := postCachePlanFixture(padding, body, true)
	cached.Solve([][]string{{"F"}})
	uncached.Solve([][]string{{"F"}})
	if !reflect.DeepEqual(cached.candidates, uncached.candidates) || !reflect.DeepEqual(cached.summaries, uncached.summaries) {
		b.Fatalf("%s: cached and uncached summary parity differs", body)
	}
}

func assertSummaryCostBenchmarkParity(b testing.TB) {
	b.Helper()
	cached, _, cachedComponents := resolvedStaticCallPlanFixture(false)
	uncached, _, uncachedComponents := resolvedStaticCallPlanFixture(true)
	cached.Solve(cachedComponents)
	uncached.Solve(uncachedComponents)
	if !reflect.DeepEqual(cached.candidates, uncached.candidates) || !reflect.DeepEqual(cached.summaries, uncached.summaries) {
		b.Fatal("resolved-call cached and uncached parity differs")
	}
}

func resolvedStaticCallPlanFixture(disabled bool) (*functionSummarySCCSolver, functionSemanticPlan, [][]string) {
	texts := strings.Split("@F(ARG)\n#DIM REF ARG\n"+strings.Repeat("PRINTL padding\n", 256)+"CALL PURE\nRETURN\n@PURE\n#FUNCTION\nRETURN", "\n")
	source := summaryTestSource("test.erb", texts)
	functions := map[string]flowir.Function{
		"F":    {Name: "F", Definite: true, ParamNames: []string{"ARG"}, ParamRefs: []bool{true}},
		"PURE": {Name: "PURE", Definite: true},
	}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	bodies := UniqueFunctionBodies(map[string]flowir.Source{"test.erb": source}, functions)
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, globals).WithPlans(plans)
	invocation := flowcall.Call{Fn: "F", Target: "PURE", Op: "CALL", At: flowir.Location{File: "test.erb", Line: 259}, TargetDefined: true, TargetDefinite: true, Source: true}
	prepared := base.Prepare(globals, functionSummaryPreparationInput{calls: []flowcall.Call{invocation}})
	invocations := ResolvedSummaryInvocations([]flowcall.Call{invocation}, nil, prepared.summaries)
	solver := newFunctionSummarySCCSolver(functionSummarySolverInput{
		config: plans, bodies: bodies, contexts: base.contexts, globals: globals,
		summaries: prepared.summaries, graph: prepared.graph,
		invocations: invocations, metrics: &flowreport.Metrics{},
	})
	solver.postCacheDisabled = disabled
	solver.InitializeComponentCandidates([]string{"F", "PURE"})
	plan := solver.BuildComponentPlans([]string{"F"})["F"]
	plan.costCallBearing = summaryCostBenchmarkCallBearing(solver, plan)
	return solver, plan, prepared.components
}

func summaryMetricValue(metrics *flowreport.Metrics, name string) uint64 {
	for _, metric := range flowreport.AnalysisMetrics(flowreport.PublishResult(flowreport.Result{}, metrics)) {
		if metric.Name == name {
			return metric.Value
		}
	}
	return 0
}

func summaryCostBucketNameForNodes(nodes int) string {
	switch {
	case nodes < 32:
		return "lt32"
	case nodes < 256:
		return "32to255"
	default:
		return "ge256"
	}
}

func summaryCostClassNameForPlan(plan functionSemanticPlan) string {
	if plan.costCallBearing {
		return "callbearing"
	}
	return "callfree"
}

func summaryFlowMayReturn(
	flow flowcall.SummaryControlFlow,
	source flowir.Source,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	nonReturning func(string) bool,
) bool {
	if len(flow.Nodes) == 0 {
		return true
	}
	reached := make([]bool, len(flow.Nodes))
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if reached[at] {
			continue
		}
		reached[at] = true
		if at == len(flow.Nodes)-1 {
			return true
		}
		node := flow.Nodes[at]
		outcome := summaryFlowCompletion(node, floweval.SummaryNodeInvocations(node, source, invocations), nonReturning)
		if outcome.Control == execution.Return {
			return true
		}
		if outcome.Control == execution.Continue {
			for edge := 0; edge < flow.Edges[at].Len(); edge++ {
				next := flow.Edges[at].At(edge)
				if !reached[next] {
					work = append(work, next)
				}
			}
		}
	}
	return false
}

func summaryFlowMayReturnWithScratch(
	flow flowcall.SummaryControlFlow,
	source flowir.Source,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	nonReturning func(string) bool,
	scratch *summaryFlowMayReturnScratch,
) bool {
	if len(flow.Nodes) == 0 {
		return true
	}
	epoch := scratch.begin(len(flow.Nodes))
	scratch.work = append(scratch.work, 0)
	for len(scratch.work) > 0 {
		at := scratch.work[len(scratch.work)-1]
		scratch.work = scratch.work[:len(scratch.work)-1]
		if scratch.visited[at] == epoch {
			continue
		}
		scratch.visited[at] = epoch
		if at == len(flow.Nodes)-1 {
			scratch.end()
			return true
		}
		node := flow.Nodes[at]
		outcome := summaryFlowCompletion(node, floweval.SummaryNodeInvocations(node, source, invocations), nonReturning)
		if outcome.Control == execution.Return {
			scratch.end()
			return true
		}
		if outcome.Control == execution.Continue {
			for edge := 0; edge < flow.Edges[at].Len(); edge++ {
				next := flow.Edges[at].At(edge)
				if scratch.visited[next] != epoch {
					scratch.work = append(scratch.work, next)
				}
			}
		}
	}
	scratch.end()
	return false
}

func assertSummaryFlowScratchParity(b testing.TB, flow flowcall.SummaryControlFlow) {
	b.Helper()
	want := summaryFlowMayReturn(flow, flowir.Source{}, nil, func(string) bool { return false })
	var scratch summaryFlowMayReturnScratch
	got := summaryFlowMayReturnWithScratch(flow, flowir.Source{}, nil, func(string) bool { return false }, &scratch)
	if got != want {
		b.Fatalf("scratch traversal parity = %t, allocating = %t", got, want)
	}
}

func summaryFlowScratchBenchmarkFlow(nodes int, shape string) flowcall.SummaryControlFlow {
	flow := flowcall.SummaryControlFlow{
		Nodes: make([]flowcall.SummaryControlFlowNode, nodes),
		Edges: make([]flowgraph.EdgeSet, nodes),
	}
	for index := 0; index+1 < nodes; index++ {
		switch shape {
		case "branch":
			flow.Edges[index] = flowgraph.NewCFGEdgeSet(index + 1)
			if index+2 < nodes {
				flow.Edges[index].Add(index + 2)
			}
		case "cycle":
			next := index + 1
			if index+1 == nodes-1 {
				next = 0
			}
			flow.Edges[index] = flowgraph.NewCFGEdgeSet(next)
			if index == nodes-2 {
				flow.Edges[index].Add(nodes - 1)
			}
		default:
			flow.Edges[index] = flowgraph.NewCFGEdgeSet(index + 1)
		}
	}
	return flow
}
