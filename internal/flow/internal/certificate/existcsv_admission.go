package certificate

import proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

func issueExistCSVCapability(catalog proofsource.CharacterCatalog) (proofsource.ExistCSVCapability, bool) {
	return proofsource.IssueExistCSVCapability(catalog)
}
