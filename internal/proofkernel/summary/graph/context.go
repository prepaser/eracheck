package graph

import (
	"maps"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/loop"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type Context struct {
	source         *source.DeclarationCatalog
	loops          *loop.Context
	mu             sync.Mutex
	availability   map[cfgAuthorityCacheKey]*CFGAuthority
	projections    map[sourceProjectionKey]*SourceProjection
	privateCache   map[any]any
	released       bool
	shadowed       map[string]bool
	shadowRevision string
}

func NewContext(catalog *source.DeclarationCatalog) *Context {
	if catalog == nil {
		return nil
	}
	return &Context{source: catalog, loops: loop.NewContext(catalog)}
}

func (c *Context) SourceCatalog() *source.DeclarationCatalog {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return nil
	}
	return c.source
}

func (c *Context) LoopContext() *loop.Context {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return nil
	}
	return c.loops
}

func (c *Context) NamePolicy() policy.NamePolicy {
	catalog := c.SourceCatalog()
	if catalog == nil {
		return policy.NamePolicy{}
	}
	return catalog.Policy()
}

func (c *Context) Release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.released = true
	c.availability = nil
	c.projections = nil
	c.privateCache = nil
	c.shadowed = nil
	c.shadowRevision = ""
	c.mu.Unlock()
	c.loops.Release()
	c.source.Release()
}

func (c *Context) ShadowNames(authority source.FunctionShadowAuthority) map[string]bool {
	revision := authority.CatalogDigest() + ":" + authority.SourceDigest() + ":" + authority.PolicyRevision()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return nil
	}
	if c.shadowed == nil || c.shadowRevision != revision {
		names := authority.Names()
		c.shadowed = make(map[string]bool, len(names))
		for _, name := range names {
			c.shadowed[name] = true
		}
		c.shadowRevision = revision
	}
	return maps.Clone(c.shadowed)
}

// LoadPrivateCache returns a context-owned value identified by a private key.
func (c *Context) LoadPrivateCache(key any) (any, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return nil, false
	}
	v, ok := c.privateCache[key]
	return v, ok
}

// StorePrivateCache stores one value per unexported owner key until release.
func (c *Context) StorePrivateCache(key, value any) (any, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.released {
		return nil, false
	}
	if previous, ok := c.privateCache[key]; ok {
		return previous, true
	}
	if c.privateCache == nil {
		c.privateCache = make(map[any]any)
	}
	c.privateCache[key] = value
	return value, true
}
