package lineage

import "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

func verifyGraphicsBuffer(site CallSiteWitness, buffer ResourceFactLineageWitness, present bool) bool {
	if buffer.Node < 0 || buffer.Node >= len(buffer.CFG.Nodes) || buffer.Fact == "" ||
		buffer.CFG.FunctionIdentity != site.FunctionIdentity || !runtimeFactCallContextCompatible(site, buffer.CFG) ||
		!runtimeCFGSourceMatches(buffer.CFG) || trimSyntaxSpace(buffer.CFG.Nodes[buffer.Node].Source, site.SyntaxPolicy) != trimSyntaxSpace(site.Statement, site.SyntaxPolicy) {
		return false
	}
	guard := application.GraphicsReturnGuard(site)
	if guard.Fact != buffer.Fact || present && (!guard.StopsIfPresent || buffer.Value != Constant(1)) || !present && buffer.Value != Constant(0) {
		return false
	}
	return VerifyResourceFactLineage(buffer)
}

// GraphicsExits binds conditional non-returning calls to one caller's source.
type GraphicsExits struct {
	authority *CFGAuthority
	digest    string
	stops     []bool
}

func (g *GraphicsExits) Add(site CallSiteWitness, buffer ResourceFactLineageWitness) bool {
	if !verifyGraphicsBuffer(site, buffer, true) {
		return false
	}
	cfg := buffer.CFG
	if g.stops == nil {
		g.authority, g.digest = cfg.Authority, RuntimeSourceDigest(cfg)
		g.stops = make([]bool, len(cfg.Nodes))
	} else if !g.matches(cfg) {
		return false
	}
	g.stops[buffer.Node] = true
	return true
}

func (g GraphicsExits) matches(cfg CFGCertificate) bool {
	return g.authority != nil && g.authority == cfg.Authority && cfg.Authority.Valid() && g.digest == RuntimeSourceDigest(cfg)
}

func (g GraphicsExits) Overrides(cfg CFGCertificate) []bool {
	if g.matches(cfg) {
		return append([]bool(nil), g.stops...)
	}
	return cfg.NonReturningOverrides()
}
