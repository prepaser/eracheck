package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestAffectedSummaryFunctionsIncludesReverseCallers(t *testing.T) {
	graph := map[string][]flowcall.SummaryInvocation{
		"A": {{Target: "B"}}, "B": {{Target: "C"}}, "D": {{Target: "E"}},
	}
	affected := affectedSummaryFunctions(graph, map[string]bool{"C": true})
	for _, name := range []string{"A", "B", "C"} {
		if !affected[name] {
			t.Fatalf("%s missing from %#v", name, affected)
		}
	}
	if affected["D"] || affected["E"] {
		t.Fatalf("unrelated functions were marked: %#v", affected)
	}
}

func TestSummaryPostFinalizationSkipsUntransferredOwners(t *testing.T) {
	solver := &functionSummarySCCSolver{
		summaries: map[string]flowcall.Summary{
			"A": {}, "B": {Globals: map[string]bool{"GLOBAL": true}},
		},
		contexts: map[string]summaryContext{"A": {}, "B": {}},
		globals:  map[string]flowir.GlobalDecl{"GLOBAL": {Known: true, Count: 1}},
		candidates: map[string]*functionSummaryCandidate{
			"A": {}, "B": {globalValues: map[string]flowvalue.Value{"GLOBAL": flowvalue.Constant(7)}, globalUnknown: map[string]bool{}},
		},
	}
	work := newSummaryComponentWorklist([]string{"A", "B"})
	observed := map[string]functionPostValues{"A": {}}
	if solver.FinalizeComponentPass([]string{"A", "B"}, nil, observed, work) {
		t.Fatal("untransferred owner changed post state")
	}
	if value, ok := solver.candidates["B"].globalValues["GLOBAL"]; !ok || !value.IsConstant() || value.Min != 7 {
		t.Fatalf("untransferred owner post value = %#v", solver.candidates["B"].globalValues)
	}
}

func TestStronglyConnectedFunctionsIncludesRecursiveComponents(t *testing.T) {
	summaries := map[string]flowcall.Summary{"A": newFunctionSummary(), "B": newFunctionSummary(), "C": newFunctionSummary()}
	graph := map[string][]flowcall.SummaryInvocation{"A": {{Target: "B"}}, "B": {{Target: "A"}}}
	components := stronglyConnectedFunctions(graph, summaries)
	found := false
	for _, component := range components {
		found = found || len(component) == 2 && component[0] == "A" && component[1] == "B"
	}
	if !found {
		t.Fatalf("components = %#v", components)
	}
}

func TestStronglyConnectedFunctionsOrdersCalleesFirst(t *testing.T) {
	summaries := map[string]flowcall.Summary{"CALLER": newFunctionSummary(), "MIDDLE": newFunctionSummary(), "CALLEE": newFunctionSummary()}
	components := stronglyConnectedFunctions(map[string][]flowcall.SummaryInvocation{
		"CALLER": {{Target: "MIDDLE"}}, "MIDDLE": {{Target: "CALLEE"}},
	}, summaries)
	position := map[string]int{}
	for index, component := range components {
		for _, name := range component {
			position[name] = index
		}
	}
	if position["CALLEE"] >= position["MIDDLE"] || position["MIDDLE"] >= position["CALLER"] {
		t.Fatalf("components are not callee-first: %#v", components)
	}
}

func TestCompactFunctionSummariesDropsOnlyEmptyStorage(t *testing.T) {
	summaries := map[string]flowcall.Summary{
		"EMPTY": {
			Globals: map[string]bool{}, RefParams: map[int]bool{},
			RefElements: map[int]map[string]bool{0: {}}, RefElementValues: map[int]map[string]flowvalue.Value{0: {}},
			CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{}, RefElements: map[int]map[string]bool{0: {}}},
		},
		"VALUE": {Globals: map[string]bool{"G": true}, RefValues: map[int]flowvalue.Value{0: flowvalue.Constant(1)}},
	}
	CompactFunctionSummaries(summaries)
	if summaries["EMPTY"].Globals != nil || summaries["EMPTY"].RefParams != nil ||
		summaries["EMPTY"].RefElements != nil || summaries["EMPTY"].RefElementValues != nil ||
		summaries["EMPTY"].CertifiedPost.Refs != nil || summaries["EMPTY"].CertifiedPost.RefElements != nil {
		t.Fatalf("empty summary storage retained: %#v", summaries["EMPTY"])
	}
	if !summaries["VALUE"].Globals["G"] || summaries["VALUE"].RefValues[0] != flowvalue.Constant(1) {
		t.Fatalf("non-empty summary storage changed: %#v", summaries["VALUE"])
	}
}

func TestSummaryReturnInvalidationDropsSharedCallFact(t *testing.T) {
	solver := &functionSummarySCCSolver{
		candidates: map[string]*functionSummaryCandidate{"F": {}},
		returnEnv:  flowvalue.Env{"$FUNC:F": flowvalue.Constant(7)},
	}
	state := solver.candidates["F"]
	changed := solver.ApplySemanticResult("F", state, functionSemanticResult{})
	if _, exists := solver.returnEnv["$FUNC:F"]; exists {
		t.Fatalf("stale function return fact survived invalidation: %#v", solver.returnEnv)
	}
	if changed&summaryReturnChanged == 0 {
		t.Fatal("return fact removal did not schedule reverse callers")
	}
}
