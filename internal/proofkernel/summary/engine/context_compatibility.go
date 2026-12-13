package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func proofCFGContextCompatible(outer, nested graph.CFGCertificate) bool {
	return outer.Profile == nested.Profile && outer.NamePolicy.Revision() == nested.NamePolicy.Revision() && outer.SyntaxPolicy.Revision() == nested.SyntaxPolicy.Revision() && proofAuthorityCompatible(outer.Authority, nested.Authority)
}

func proofFunctionShadowCompatible(outer graph.CFGCertificate, shadow *source.FunctionShadowAuthority) bool {
	if outer.Authority == nil {
		return true
	}
	if !outer.Authority.Valid() || shadow == nil || !shadow.ValidFor(outer.NamePolicy) {
		return false
	}
	return shadow.PolicyRevision() == outer.Authority.PolicyRevision() && shadow.CatalogDigest() == outer.Authority.CatalogDigest() && shadow.SourceDigest() == outer.Authority.SourceDigest()
}

func ProofFunctionShadowCompatible(outer graph.CFGCertificate, shadow *source.FunctionShadowAuthority) bool {
	return proofFunctionShadowCompatible(outer, shadow)
}
func proofAuthorityCompatible(left, right *graph.CFGAuthority) bool {
	return graph.AuthoritiesCompatible(left, right)
}
func AuthoritiesCompatible(left, right *graph.CFGAuthority) bool {
	return graph.AuthoritiesCompatible(left, right)
}
