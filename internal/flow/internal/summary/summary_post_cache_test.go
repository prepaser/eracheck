package summary

import (
	"reflect"
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func postCacheFixture(body string, disabled bool) (*functionSummarySCCSolver, [][]string) {
	lines := strings.Split("@F(ARG)\n#DIM REF ARG\n"+strings.Repeat("PRINTL padding\n", 40)+body, "\n")
	source := summaryTestSource("test.erb", lines)
	functions := map[string]flowir.Function{"F": {Name: "F", Definite: true, ParamNames: []string{"ARG"}, ParamRefs: []bool{true}}}
	globals := map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}}
	functionBody := flowir.Body{FunctionIR: flowir.FunctionIR{Name: "F", Declaration: 0, End: len(lines)}, Source: source}
	bodies := map[string]flowir.Body{"F": functionBody}
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, globals).WithPlans(plans)
	prepared := base.Prepare(globals, functionSummaryPreparationInput{})
	s := newFunctionSummarySCCSolver(functionSummarySolverInput{
		config: plans, bodies: bodies, contexts: base.contexts, globals: globals,
		summaries: prepared.summaries, graph: prepared.graph, invocations: map[flowir.Location][]flowcall.SummaryInvocation{}, metrics: &flowreport.Metrics{},
	})
	s.postCacheDisabled = disabled
	return s, prepared.components
}

func TestSummaryPostCacheMatchesUncachedSolver(t *testing.T) {
	for _, body := range []string{
		"ARG = 7\nGLOBAL = 4\nDELALLCHARA\nRETURN",
		"IF TARGET\nARG = 7\nGLOBAL = 4\nELSE\nARG = 9\nGLOBAL = 6\nENDIF\nRETURN",
		"IF TARGET\nARG = 7\nGLOBAL = 4\nENDIF\nRETURN",
		"DELALLCHARA\nIF TARGET\nADDVOIDCHARA\nENDIF\nRETURN",
	} {
		cached, components := postCacheFixture(body, false)
		uncached, otherComponents := postCacheFixture(body, true)
		cached.Solve(components)
		uncached.Solve(otherComponents)
		if !reflect.DeepEqual(cached.candidates, uncached.candidates) {
			t.Fatalf("%s: candidate mismatch\ncached=%+v\nuncached=%+v", body, cached.candidates["F"], uncached.candidates["F"])
		}
		a, b := cached.summaries["F"], uncached.summaries["F"]
		if !reflect.DeepEqual(summaryEffectSurfaceOf(a), summaryEffectSurfaceOf(b)) || a.Certified != b.Certified ||
			flowcall.SummaryCharacterCountValue(a) != flowcall.SummaryCharacterCountValue(b) || a.ReturnState != b.ReturnState {
			t.Fatalf("%s: certification/effect mismatch", body)
		}
		if cached.metrics.SummaryPostCacheHits == 0 || uncached.metrics.SummaryPostCacheHits != 0 ||
			cached.metrics.SummaryPostPropagations >= uncached.metrics.SummaryPostPropagations {
			t.Fatalf("cache did not reduce propagation: %+v vs %+v", cached.metrics, uncached.metrics)
		}
		if cached.postCaches != nil {
			t.Fatal("cache survived component certification")
		}
	}
}

func TestSummaryPostCacheRejectsCallDependencies(t *testing.T) {
	for _, body := range []string{"CALL UNKNOWN\nRETURN", "RETURNF VALUE(1)", "CALLFORM %TARGET%\nRETURN"} {
		s, _ := postCacheFixture(body, false)
		s.InitializeComponentCandidates([]string{"F"})
		plans := s.BuildComponentPlans([]string{"F"})
		s.PreparePostCaches([]string{"F"}, plans)
		if len(s.postCaches) != 0 {
			t.Fatalf("call-bearing plan cached: %s", body)
		}
	}
	entry := &summaryPostCacheEntry{}
	first := entry.ForGeneration(1)
	first.ready = true
	if !entry.ForGeneration(1).ready || entry.ForGeneration(2).ready {
		t.Fatal("effect generation not respected")
	}
}

func BenchmarkSummaryPostCache(b *testing.B) {
	for _, cached := range []bool{false, true} {
		name := "uncached"
		if cached {
			name = "cached"
		}
		b.Run(name, func(b *testing.B) {
			body := "ARG = 7\nGLOBAL = 4\nDELALLCHARA\n" + strings.Repeat("GLOBAL = GLOBAL + 1\n", 256) + "RETURN"
			s, _ := postCacheFixture(body, !cached)
			s.InitializeComponentCandidates([]string{"F"})
			plans := s.BuildComponentPlans([]string{"F"})
			s.PreparePostCaches([]string{"F"}, plans)
			b.ReportAllocs()
			for b.Loop() {
				if entry := s.postCaches["F"]; entry != nil {
					entry.cache.ready = false
				}
				s.TransferSummaryPlan("F", plans["F"], s.ComponentNonReturning)
				s.TransferSummaryPlan("F", plans["F"], s.ComponentNonReturning)
			}
		})
	}
}
