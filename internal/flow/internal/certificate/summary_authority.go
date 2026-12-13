package certificate

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (facts KernelProofFacts) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthority(facts.State, name)
}
