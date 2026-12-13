package engine

import (
	"fmt"
	"slices"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func summaryPromotionFixture() []SummaryFunction {
	functions := []SummaryFunction{
		{Name: "MAKE", Header: "@MAKE", Profile: value.EngineEmueraEM, Declarations: []string{"#DIM DYNAMIC USER_N"},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: `USER_N = MAP_CREATE("items")`}, {Source: "DELALLCHARA"}, {Source: "RETURN"}}},
			ClaimResources: map[string]value.Value{testSummaryMapItemsState: Constant(1)}, ClaimCharacterCount: Constant(0)},
		{Name: "MAIN", Header: "@MAIN", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL MAKE"}, {Source: "RETURN"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "MAKE"}}}, ClaimResources: map[string]value.Value{testSummaryMapItemsState: Constant(1)}, ClaimCharacterCount: Constant(0)},
		{Name: "TOP", Header: "@TOP", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL MAIN"}, {Source: "RETURN"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "MAIN"}}}, ClaimResources: map[string]value.Value{testSummaryMapItemsState: Constant(1)}, ClaimCharacterCount: Constant(0)},
	}
	for i := range 12 {
		name := fmt.Sprintf("UNRELATED%d", i)
		functions = append(functions, SummaryFunction{Name: name, Header: "@" + name,
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}}})
	}
	return functions
}

func solveSummaryFullScanOracle(c *summaryVerificationContext, functions []SummaryFunction) {
	seeds := make([]string, len(functions))
	for i, f := range functions {
		seeds[i] = f.Name
	}
	for {
		c.solveDataflow(seeds)
		if len(c.promoteCharacterCountPosts(functions)) == 0 && len(c.promoteResourcePosts(functions)) == 0 {
			return
		}
	}
}

func TestSummaryPromotionWorklistParity(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		makeContext := func() (*summaryVerificationContext, []SummaryFunction) {
			functions := summaryPromotionFixture()
			if reverse {
				slices.Reverse(functions)
			}
			c := newSummaryVerification(functions, nil)
			c.metrics = new(summarySolverMetrics)
			return c, functions
		}
		candidate, funcs := makeContext()
		oracle, oldFuncs := makeContext()
		candidate.solve(funcs)
		solveSummaryFullScanOracle(oracle, oldFuncs)
		for name, expected := range oracle.states {
			if !sameSummaryState(candidate.states[name], expected) {
				t.Fatalf("summary changed for %s", name)
			}
		}
		if candidate.metrics.transfers >= oracle.metrics.transfers || candidate.metrics.promotions >= oracle.metrics.promotions {
			t.Fatalf("work did not decrease: candidate=%+v oracle=%+v", candidate.metrics, oracle.metrics)
		}
		if !candidate.states["TOP"].resourcesCertified[testSummaryMapItemsState] || !candidate.states["TOP"].characterCountCertified {
			t.Fatal("certification did not propagate to reverse callers")
		}
		t.Logf("candidate=%+v oracle=%+v", candidate.metrics, oracle.metrics)
	}
}

func BenchmarkSummaryPromotionWorklist(b *testing.B) {
	for _, fullScan := range []bool{false, true} {
		b.Run(fmt.Sprintf("full-scan=%v", fullScan), func(b *testing.B) {
			for b.Loop() {
				functions := summaryPromotionFixture()
				c := newSummaryVerification(functions, nil)
				if fullScan {
					solveSummaryFullScanOracle(c, functions)
				} else {
					c.solve(functions)
				}
			}
		})
	}
}
