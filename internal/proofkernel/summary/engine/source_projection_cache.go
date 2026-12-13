package engine

import (
	"crypto/sha256"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
)

func sourceProjectionDigest(c graph.CFGCertificate) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString("source-only-loop-graph-v1")
	h.WriteString(c.FunctionIdentity)
	h.WriteString(c.NamePolicy.Revision())
	h.WriteString(c.SyntaxPolicy.Revision())
	h.WriteUint64(uint64(c.Profile))
	if c.Authority != nil {
		h.WriteString(c.Authority.CatalogDigest())
		h.WriteString(c.Authority.SourceDigest())
		h.WriteString(c.Authority.PolicyRevision())
		h.WriteString(c.Authority.SyntaxPolicy().Revision())
		h.WriteUint64(uint64(c.Authority.Profile()))
	}
	h.WriteUint64(uint64(len(c.Nodes)))
	for _, node := range c.Nodes {
		h.WriteString(node.Source)
	}
	return h.Sum256()
}

// SourceProjectionHasOutsideEntry recompiles only source text, without trusting
// the producer's metadata or graph. Cached projections remain verifier-owned.
func SourceProjectionHasOutsideEntry(c graph.CFGCertificate, header, end int) bool {
	if header < 0 || end < header || end >= len(c.Nodes) {
		return true
	}
	authority := c.Authority
	if authority != nil && authority.Valid() && authority.Profile() == c.Profile &&
		authority.PolicyRevision() == c.NamePolicy.Revision() && authority.SyntaxMatches(c.SyntaxPolicy) {
		context := authority.Context()
		if context != nil {
			digest := sourceProjectionDigest(c)
			proof := summaryauth.IssueCFGTopologyProof(digest)
			if projection, ok := context.CachedSourceProjection(authority, digest, proof); ok {
				if outside, valid := projection.HasOutsideEntry(header, end); valid {
					return outside
				}
			}
			compiled := compileSourceProjection(c)
			if projection, ok := context.StoreSourceProjection(authority, digest, compiled, len(c.Nodes), proof); ok {
				if outside, valid := projection.HasOutsideEntry(header, end); valid {
					return outside
				}
			}
			return sourceProjectionHasOutsideEntry(compiled, len(c.Nodes), header, end)
		}
	}
	return sourceProjectionHasOutsideEntry(compileSourceProjection(c), len(c.Nodes), header, end)
}

func compileSourceProjection(c graph.CFGCertificate) *graph.CompiledCFG {
	projected := make([]graph.Node, len(c.Nodes))
	for i, node := range c.Nodes {
		projected[i].Source = node.Source
	}
	return Compile(graph.CFGCertificate{Nodes: projected, NamePolicy: c.NamePolicy, SyntaxPolicy: c.SyntaxPolicy, Profile: c.Profile})
}

func sourceProjectionHasOutsideEntry(compiled *graph.CompiledCFG, count, header, end int) bool {
	for from := range count {
		if from >= header && from <= end {
			continue
		}
		for _, to := range compiled.Successors(from) {
			if int(to) > header && int(to) <= end {
				return true
			}
		}
	}
	return false
}
