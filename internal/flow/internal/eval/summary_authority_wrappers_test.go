package eval

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSummaryAuthoritySurvivesStateWrappers(t *testing.T) {
	summary := summaryDependencyFixture(t, "F", nil, "7")
	authority := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": summary})
	assertAuthority := func(reader flowstate.Reader) {
		t.Helper()
		if _, ok := flowcall.LookupSummaryAuthority(reader, "F"); !ok {
			t.Fatalf("state wrapper %T dropped summary authority", reader)
		}
	}
	base := MapStateView{Values: flowvalue.Env{"X": flowvalue.Constant(1)}, Authority: authority}
	assertAuthority(base)
	assertAuthority(base.CloneAbstractState())
	assertAuthority(base.JoinAbstractState(base))
	assertAuthority(base.WidenAbstractState(base))

	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, flowvalue.Env{"X": flowvalue.Constant(1)}, flowstate.FactState{})
	fact := FactStateView{State: &facts, Interner: interner, Authority: authority}
	assertAuthority(fact.CloneAbstractState())
	assertAuthority(fact.JoinAbstractState(fact))
	assertAuthority(fact.WidenAbstractState(fact))

	small := NewSmallStateWithAuthority(flowvalue.Env{"X": flowvalue.Constant(1)}, authority, base.NamePolicy)
	assertAuthority(small.CloneAbstractState())
	assertAuthority(small.JoinAbstractState(small.CloneAbstractState()))
	assertAuthority(small.WidenAbstractState(small.CloneAbstractState()))

	overlay := NewOverlayStateWithAuthority(flowvalue.Env{"X": flowvalue.Constant(1)}, authority, base.NamePolicy)
	assertAuthority(overlay.CloneAbstractState())
	assertAuthority(overlay.JoinAbstractState(overlay))
	assertAuthority(overlay.WidenAbstractState(overlay))

	assertAuthority(&RecordingStateReader{Source: base})
	assertAuthority(OverlayStateReader{Parent: base, Values: map[string]flowvalue.Value{}})
}
