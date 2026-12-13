package lineage

import "sync"

var runtimeFactCFGCacheKey = &struct{ marker byte }{}

type runtimeFactCFGKey struct {
	authority *CFGAuthority
	digest    string
}

type runtimeFactCFGEntry struct {
	compiled  *CompiledCFG
	offsets   []uint32
	targets   []uint32
	reachable []bool
}

type runtimeFactCFGCache struct {
	mu      sync.Mutex
	entries map[runtimeFactCFGKey]runtimeFactCFGEntry
}

func compileRuntimeFactCFG(certificate CFGCertificate) (*CompiledCFG, []bool) {
	authority := certificate.Authority
	if authority != nil && (!authority.Valid() || authority.Context() == nil || authority.Catalog() == nil) {
		return nil, nil
	}
	// The source digest is shared by graphs with different FORM bindings.
	if authority == nil || !authority.Catalog().HasPrivateSnapshot() || hasRuntimeFactFormBinding(certificate) {
		compiled := Compile(certificate)
		if compiled == nil {
			return nil, nil
		}
		return compiled, compiled.Reachable(nil)
	}
	context, catalog := authority.Context(), authority.Catalog()
	item, ok := context.LoadPrivateCache(runtimeFactCFGCacheKey)
	if !ok {
		item, ok = context.StorePrivateCache(runtimeFactCFGCacheKey, &runtimeFactCFGCache{entries: make(map[runtimeFactCFGKey]runtimeFactCFGEntry)})
		if !ok {
			return nil, nil
		}
	}
	cache := item.(*runtimeFactCFGCache)
	key := runtimeFactCFGKey{authority: authority, digest: RuntimeSourceDigest(certificate)}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, exists := cache.entries[key]
	if !exists {
		compiled := Compile(certificate)
		if compiled == nil {
			return nil, nil
		}
		offsets, targets, _ := compiled.CSR()
		entry = runtimeFactCFGEntry{compiled: compiled, offsets: offsets, targets: targets, reachable: compiled.Reachable(nil)}
		if !authority.Valid() || authority.Catalog() != catalog || !catalog.HasPrivateSnapshot() {
			return nil, nil
		}
		cache.entries[key] = entry
	}
	if !authority.Valid() || authority.Catalog() != catalog || !catalog.HasPrivateSnapshot() {
		return nil, nil
	}
	compiled, ok := entry.compiled.WithCSR(entry.offsets, entry.targets)
	if !ok {
		return nil, nil
	}
	return compiled, append([]bool(nil), entry.reachable...)
}

func hasRuntimeFactFormBinding(certificate CFGCertificate) bool {
	for _, node := range certificate.Nodes {
		if node.DynamicTarget && node.FormTarget != nil {
			return true
		}
	}
	return false
}
