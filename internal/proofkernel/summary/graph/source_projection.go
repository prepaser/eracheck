package graph

import (
	"crypto/sha256"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
)

type sourceProjectionKey struct {
	authority *CFGAuthority
	digest    [sha256.Size]byte
}

// SourceProjection owns an immutable, source-only graph snapshot.
type SourceProjection struct {
	context     *Context
	authority   *CFGAuthority
	catalog     *source.DeclarationCatalog
	offsets     []uint32
	targets     []uint32
	sourceCount int
}

func (c *Context) sourceProjectionCatalog(authority *CFGAuthority, digest [sha256.Size]byte, authorization summaryauth.CFGTopologyProof) *source.DeclarationCatalog {
	if c == nil || authority == nil || authority.Context() != c || !authorization.Matches(digest) || !authority.Valid() {
		return nil
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() {
		return nil
	}
	return catalog
}

// CachedSourceProjection returns only snapshots issued by the summary verifier.
func (c *Context) CachedSourceProjection(authority *CFGAuthority, digest [sha256.Size]byte, authorization summaryauth.CFGTopologyProof) (*SourceProjection, bool) {
	catalog := c.sourceProjectionCatalog(authority, digest, authorization)
	if catalog == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released || c.source != catalog {
		return nil, false
	}
	projection, found := c.projections[sourceProjectionKey{authority: authority, digest: digest}]
	return projection, found
}

// StoreSourceProjection copies the graph once; its mutable representation never escapes.
func (c *Context) StoreSourceProjection(authority *CFGAuthority, digest [sha256.Size]byte, compiled *CompiledCFG, sourceCount int, authorization summaryauth.CFGTopologyProof) (*SourceProjection, bool) {
	catalog := c.sourceProjectionCatalog(authority, digest, authorization)
	if catalog == nil || compiled == nil || sourceCount < 0 || compiled.NodeCount() != sourceCount+1 {
		return nil, false
	}
	offsets, targets, _ := compiled.CSR()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released || c.source != catalog {
		return nil, false
	}
	key := sourceProjectionKey{authority: authority, digest: digest}
	if previous := c.projections[key]; previous != nil {
		return previous, true
	}
	if c.projections == nil {
		c.projections = make(map[sourceProjectionKey]*SourceProjection)
	}
	projection := &SourceProjection{context: c, authority: authority, catalog: catalog, offsets: offsets, targets: targets, sourceCount: sourceCount}
	c.projections[key] = projection
	return projection, true
}

func (p *SourceProjection) valid() bool {
	return p != nil && p.context != nil && p.authority != nil && p.authority.Context() == p.context &&
		p.authority.Valid() && p.authority.Catalog() == p.catalog && p.catalog.HasPrivateSnapshot()
}

// HasOutsideEntry reports edges from outside a loop into its interior.
func (p *SourceProjection) HasOutsideEntry(header, end int) (bool, bool) {
	if !p.valid() || header < 0 || end < header || end >= p.sourceCount {
		return false, false
	}
	for from := range p.sourceCount {
		if from >= header && from <= end {
			continue
		}
		for _, to := range p.targets[p.offsets[from]:p.offsets[from+1]] {
			if int(to) > header && int(to) <= end {
				return true, p.valid()
			}
		}
	}
	return false, p.valid()
}
