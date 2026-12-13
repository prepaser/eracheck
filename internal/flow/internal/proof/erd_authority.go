package proof

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
)

func (r fallbackStateReader) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	if capability, present := flowcertificate.LookupERDAuthority(r.primary, variable, dimension, explicit); present {
		return capability, true
	}
	return flowcertificate.LookupERDAuthority(r.fallback, variable, dimension, explicit)
}

func (r chainedStateReader) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	for _, source := range r.readers {
		if capability, present := flowcertificate.LookupERDAuthority(source, variable, dimension, explicit); present {
			return capability, true
		}
	}
	return proofsource.ERDNameCapability{}, false
}
