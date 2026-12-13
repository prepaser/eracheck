package certificate

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type SyntaxPolicyReader interface {
	SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool)
}

type existCSVAuthorityReader interface {
	LookupExistCSV() (proofsource.ExistCSVCapability, bool)
}

type erdAuthorityReader interface {
	LookupERDCapability(string, int, bool) (proofsource.ERDNameCapability, bool)
}

func LookupExistCSVAuthority(reader interface{}) (proofsource.ExistCSVCapability, bool) {
	if source, ok := reader.(existCSVAuthorityReader); ok {
		return source.LookupExistCSV()
	}
	return proofsource.ExistCSVCapability{}, false
}

func LookupERDAuthority(reader interface{}, variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	if source, ok := reader.(erdAuthorityReader); ok {
		return source.LookupERDCapability(variable, dimension, explicit)
	}
	return proofsource.ERDNameCapability{}, false
}
