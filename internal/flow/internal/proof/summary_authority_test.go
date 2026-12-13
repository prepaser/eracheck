package proof

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestSummaryAuthorityIsOutsideMutableFacts(t *testing.T) {
	authority := testReturnAuthority(t, "F", nil, "7", constant(7))
	state := proofSummaryStateView{values: abstractEnv{}, authority: *authority}
	facts := flowcertificate.KernelProofFacts{State: state}
	if _, ok := facts.Lookup("$SUMMARYAUTH:F"); ok {
		t.Fatal("summary authority leaked into mutable facts")
	}
	if _, ok := facts.LookupSummary("F"); !ok {
		t.Fatal("typed authority was not available through the state reader")
	}
	state.values["X"] = constant(1)
	if _, ok := facts.LookupSummary("F"); !ok {
		t.Fatal("mutable state update invalidated immutable authority")
	}
}

func TestSummaryAuthoritySurvivesProofStateWrappers(t *testing.T) {
	authority := testReturnAuthority(t, "F", nil, "7", constant(7))
	base := proofSummaryStateView{values: abstractEnv{"X": constant(1)}, authority: *authority}
	readers := []flowstate.Reader{
		base,
		fallbackStateReader{primary: base, fallback: integerFactReader{}},
		chainedStateReader{readers: []flowstate.Reader{integerFactReader{}, base}},
	}
	for _, reader := range readers {
		if _, ok := flowcall.LookupSummaryAuthority(reader, "F"); !ok {
			t.Fatalf("state wrapper %T dropped summary authority", reader)
		}
	}
}

func TestSummaryAuthorityPrecedenceIsPresenceAware(t *testing.T) {
	authority := testReturnAuthority(t, "F", nil, "7", constant(7))
	empty := proofSummaryStateView{values: abstractEnv{}, authority: proofSummaryAuthority{entries: map[string]pksummary.SummaryCallCapability{}}}
	valid := proofSummaryStateView{values: abstractEnv{}, authority: *authority}
	if _, ok := flowcall.LookupSummaryAuthority(fallbackStateReader{primary: empty, fallback: valid}, "F"); !ok {
		t.Fatal("missing primary authority did not use a valid fallback")
	}
	if _, ok := flowcall.LookupSummaryAuthority(fallbackStateReader{primary: valid, fallback: empty}, "F"); !ok {
		t.Fatal("valid primary authority was not retained")
	}
	staleCapability := authority.entries["F"]
	staleCapability.Revision.SHA256 = "stale"
	stale := proofSummaryStateView{authority: proofSummaryAuthority{entries: map[string]pksummary.SummaryCallCapability{"F": staleCapability}}}
	if _, ok := flowcall.LookupSummaryAuthority(fallbackStateReader{primary: stale, fallback: valid}, "F"); ok {
		t.Fatal("stale primary authority fell through to a valid fallback")
	}
}

func TestSummaryAuthorityMissingThroughEveryReader(t *testing.T) {
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, nil, flowstate.FactState{})
	readers := []flowstate.Reader{
		mapStateView{}, integerFactReader{}, floweval.FactStateView{State: &facts, Interner: interner},
		floweval.NewSmallStateWithAuthority(nil, nil, pkpolicy.NamePolicy{}),
		floweval.NewOverlayStateWithAuthority(nil, nil, pkpolicy.NamePolicy{}),
		fallbackStateReader{},
		chainedStateReader{readers: []flowstate.Reader{nil, mapStateView{}}},
		&floweval.RecordingStateReader{Source: mapStateView{}},
	}
	for _, reader := range readers {
		if _, found := flowcall.LookupSummaryAuthority(reader, "F"); found {
			t.Fatalf("missing authority was synthesized by %T", reader)
		}
	}
	if _, found := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": {}}).LookupSummary("F"); found {
		t.Fatal("uncertified function gained authority")
	}
}

func TestSummaryAuthorityVisibilityMatchesReferencedFacts(t *testing.T) {
	a := testReturnAuthority(t, "A", nil, "1", constant(1))
	b := testReturnAuthority(t, "B", nil, "2", constant(2))
	all := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{
		"A": {Capability: a.entries["A"].Capability, SourceRevision: a.entries["A"].Revision},
		"B": {Capability: b.entries["B"].Capability, SourceRevision: b.entries["B"].Revision},
	})
	selected := all.SelectReferenced(map[string]bool{"A": true})
	if _, ok := selected.LookupSummary("A"); !ok {
		t.Fatal("referenced summary authority was not selected")
	}
	if _, ok := selected.LookupSummary("B"); ok {
		t.Fatal("unreferenced summary authority leaked into the state")
	}
}

func TestSummaryAuthorityRejectsStaleRevision(t *testing.T) {
	authority := testReturnAuthority(t, "F", nil, "7", constant(7))
	capability := authority.entries["F"]
	capability.Revision.SHA256 = "stale"
	stale := proofSummaryStateView{authority: proofSummaryAuthority{entries: map[string]pksummary.SummaryCallCapability{"F": capability}}}
	if _, ok := flowcall.LookupSummaryAuthority(stale, "F"); ok {
		t.Fatal("stale summary authority remained active")
	}
}

func TestSummaryAuthorityGenerationMismatchDropsOnJoin(t *testing.T) {
	left := testReturnAuthority(t, "F", nil, "7", constant(7))
	right := testReturnAuthority(t, "F", nil, "8", constant(8))
	leftEntry, rightEntry := left.entries["F"], right.entries["F"]
	leftLookup := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": {Capability: leftEntry.Capability, SourceRevision: leftEntry.Revision}})
	rightLookup := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": {Capability: rightEntry.Capability, SourceRevision: rightEntry.Revision}})
	leftState := floweval.MapStateView{Values: abstractEnv{"X": constant(1)}, Authority: leftLookup}
	rightState := floweval.MapStateView{Values: abstractEnv{"X": constant(1)}, Authority: rightLookup}
	if leftState.EqualAbstractState(rightState) {
		t.Fatal("different authority generations compared equal")
	}
	if _, ok := flowcall.LookupSummaryAuthority(leftState.JoinAbstractState(rightState), "F"); ok {
		t.Fatal("authority from mismatched generation survived join")
	}
	if _, ok := flowcall.LookupSummaryAuthority(leftState.WidenAbstractState(rightState), "F"); ok {
		t.Fatal("authority from mismatched generation survived widen")
	}
}
