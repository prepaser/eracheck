package call

func AbstractWritesCertified(summary Summary) bool {
	return summary.Certified&(SummaryCertifiedWrites|SummaryCertifiedMutationFootprint) ==
		SummaryCertifiedWrites|SummaryCertifiedMutationFootprint
}
