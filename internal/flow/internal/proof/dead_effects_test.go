package proof

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestDeadTailPredicateKeepsUnknownAndForeignLocations(t *testing.T) {
	calls := []flowcall.Call{
		{Fn: "F", At: flowir.Location{File: "a.erb", Line: 4}},
		{Fn: "F", At: flowir.Location{File: "a.erb", Line: 3}},
		{Fn: "F"},
		{Fn: "G", At: flowir.Location{File: "a.erb", Line: 4}},
		{Fn: "F", At: flowir.Location{File: "b.erb", Line: 4}},
	}
	tails := map[string]flowir.Location{"F": {File: "a.erb", Line: 3}}
	if !floweval.SummaryInputIsDead(tails, calls[0].Fn, calls[0].At) ||
		floweval.SummaryInputIsDead(tails, calls[1].Fn, calls[1].At) ||
		floweval.SummaryInputIsDead(tails, calls[2].Fn, calls[2].At) ||
		floweval.SummaryInputIsDead(tails, calls[3].Fn, calls[3].At) ||
		floweval.SummaryInputIsDead(tails, calls[4].Fn, calls[4].At) {
		t.Fatalf("dead-tail predicate changed source-location semantics: %+v", calls)
	}

	owners := floweval.SummaryDeadAnalysisOwners(map[string]flowcall.Summary{}, calls, nil, nil, tails)
	if len(owners) != 2 || !owners["F"] || !owners["G"] {
		t.Fatalf("dead-tail owner selection = %#v", owners)
	}
}

func TestDeadTailUnknownCallsAndFormsAreSkippedWithoutFiltering(t *testing.T) {
	tails := map[string]flowir.Location{"F": {File: "a.erb", Line: 3}}
	at := func(line int) flowir.Location { return flowir.Location{File: "a.erb", Line: line} }
	summaries := map[string]flowcall.Summary{"F": {}, "G": {}}
	calls := []flowcall.Call{
		{Fn: "F", Target: "UNKNOWN", At: at(4)},
		{Fn: "G", Target: "UNKNOWN", At: at(4)},
	}
	forms := []flowcall.FormRef{
		{Fn: "F", Prefix: "DYNAMIC", At: at(5)},
		{Fn: "G", Prefix: "DYNAMIC", At: at(5)},
	}
	owners := floweval.SummaryDeadAnalysisOwners(summaries, calls, nil, forms, tails)
	if owners["F"] || !owners["G"] || len(owners) != 1 {
		t.Fatalf("dead-tail owner filtering changed: %#v", owners)
	}
}

func TestDeadTailFormCannotBorrowAnotherOwnersLocation(t *testing.T) {
	tails := map[string]flowir.Location{"F": {File: "a.erb", Line: 3}}
	forms := []flowcall.FormRef{{Fn: "F", At: flowir.Location{File: "a.erb", Line: 4}}, {Fn: "G", At: flowir.Location{File: "a.erb", Line: 4}}}
	owners := floweval.SummaryDeadAnalysisOwners(map[string]flowcall.Summary{"F": {}, "G": {}}, nil, nil, forms, tails)
	if owners["F"] || !owners["G"] || len(owners) != 1 {
		t.Fatalf("dead-tail forms shared an owner location: %#v", owners)
	}
}
