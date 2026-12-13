package proof

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBranchReturnReadersPreserveAuthority(t *testing.T) {
	plan := &flowcall.BranchPlan{}
	table := flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": {BranchPlan: plan}})
	base := floweval.MapStateView{Authority: table}
	readers := []interface {
		LookupBranchReturn(string) (*flowcall.BranchPlan, bool)
	}{
		base, floweval.FactStateView{Authority: table}, floweval.SmallStateView{Authority: table}, floweval.OverlayStateView{Authority: table},
		&floweval.RecordingStateReader{Source: base}, floweval.OverlayStateReader{Parent: base},
		fallbackStateReader{primary: base}, fallbackStateReader{primary: integerFactReader{}, fallback: base},
		chainedStateReader{readers: []flowstate.Reader{integerFactReader{}, base}},
	}
	for _, reader := range readers {
		if got, ok := reader.LookupBranchReturn("f"); !ok || got != plan {
			t.Fatalf("%T lost branch plan: %p/%v", reader, got, ok)
		}
		if got, ok := reader.LookupBranchReturn("missing"); ok || got != nil {
			t.Fatalf("%T fabricated missing plan", reader)
		}
	}
	for _, reader := range []interface {
		LookupBranchReturn(string) (*flowcall.BranchPlan, bool)
	}{&floweval.RecordingStateReader{Source: integerFactReader{}}, floweval.OverlayStateReader{Parent: integerFactReader{}}, fallbackStateReader{}} {
		if got, ok := reader.LookupBranchReturn("F"); ok || got != nil {
			t.Fatalf("%T fabricated unsupported plan", reader)
		}
	}
}

func TestBranchReturnPrimaryEntryShadowsOldPlan(t *testing.T) {
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "F", Header: "@F", RequestCapability: true,
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 7"}}},
		ClaimMayReturn: true, ClaimReturn: pkvalue.Constant(7), ClaimPure: true,
	}}, nil)["F"]
	if verified.Capability == nil || !verified.Capability.Valid() {
		t.Fatal("missing current summary authority")
	}
	primary := floweval.MapStateView{Authority: flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{
		"F": {Capability: verified.Capability, SourceRevision: verified.Capability.SourceRevision()},
	})}
	fallback := floweval.MapStateView{Authority: flowcall.FunctionSummaryAuthorities(map[string]flowcall.Summary{"F": {BranchPlan: &flowcall.BranchPlan{}}})}
	for _, reader := range []interface {
		LookupBranchReturn(string) (*flowcall.BranchPlan, bool)
	}{fallbackStateReader{primary: primary, fallback: fallback}, chainedStateReader{readers: []flowstate.Reader{primary, fallback}}} {
		if got, present := reader.LookupBranchReturn("F"); !present || got != nil {
			t.Fatalf("%T fell through current summary to obsolete plan", reader)
		}
	}
}
