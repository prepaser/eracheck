package eval

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
)

func (v MapStateView) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return v.Authority.LookupERDCapability(variable, dimension, explicit)
}

func (v FactStateView) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return v.Authority.LookupERDCapability(variable, dimension, explicit)
}

func (v OverlayStateView) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return v.Authority.LookupERDCapability(variable, dimension, explicit)
}

func (v SmallStateView) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return v.Authority.LookupERDCapability(variable, dimension, explicit)
}

func (r OverlayStateReader) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return flowcertificate.LookupERDAuthority(r.Parent, variable, dimension, explicit)
}

func (r RecordingStateReader) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return flowcertificate.LookupERDAuthority(r.Source, variable, dimension, explicit)
}
