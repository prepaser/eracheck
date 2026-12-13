package certificate

import proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

func (facts KernelProofFacts) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return LookupExistCSVAuthority(facts.State)
}
