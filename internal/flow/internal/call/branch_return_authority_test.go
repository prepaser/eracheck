package call

import (
	"testing"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestBranchReturnEntryWithoutCapabilityRemainsPresent(t *testing.T) {
	table := &Lookup{entries: map[string]pksummary.SummaryCallCapability{"F": {}}}
	if plan, present := table.LookupBranchReturn("f"); !present || plan != nil {
		t.Fatalf("current entry lost shadowing authority: %p/%v", plan, present)
	}
	if plan, present := table.LookupBranchReturn("missing"); present || plan != nil {
		t.Fatalf("missing entry fabricated authority: %p/%v", plan, present)
	}
}
