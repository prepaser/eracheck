package call

import (
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type summaryAuthorityReader interface {
	LookupSummary(string) (pksummary.SummaryCallCapability, bool)
}

type summaryAuthorityEntryReader interface {
	LookupSummaryEntry(string) (pksummary.SummaryCallCapability, bool)
}

type branchReturnAuthorityReader interface {
	LookupBranchReturn(string) (*BranchPlan, bool)
}

func LookupSummaryAuthority(reader interface{}, name string) (pksummary.SummaryCallCapability, bool) {
	if source, ok := reader.(summaryAuthorityEntryReader); ok {
		bundle, present := source.LookupSummaryEntry(name)
		if !present || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
			return pksummary.SummaryCallCapability{}, false
		}
		return bundle, true
	}
	if source, ok := reader.(summaryAuthorityReader); ok {
		return source.LookupSummary(name)
	}
	return pksummary.SummaryCallCapability{}, false
}

func LookupSummaryAuthorityEntry(reader interface{}, name string) (pksummary.SummaryCallCapability, bool) {
	if source, ok := reader.(summaryAuthorityEntryReader); ok {
		return source.LookupSummaryEntry(name)
	}
	return pksummary.SummaryCallCapability{}, false
}

func LookupBranchReturnAuthority(reader interface{}, name string) (*BranchPlan, bool) {
	if source, ok := reader.(branchReturnAuthorityReader); ok {
		return source.LookupBranchReturn(name)
	}
	return nil, false
}
