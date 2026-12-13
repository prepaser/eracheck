package source

import (
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type FunctionInspection struct {
	mu                               sync.Mutex
	catalog                          *DeclarationCatalog
	digest, revision, policyRevision string
	files                            map[string]*declarationFileSnapshot
}

func (c *DeclarationCatalog) BeginInspection() (*FunctionInspection, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.incomplete || !c.headersMatchLocked() || sourceCatalogReaderDigestLocked(c) != c.sourceDigest {
		return nil, false
	}
	if c.functionDefinitions == nil {
		c.functionDefinitions = make(map[string]forSourceCatalogDefinition)
		for _, file := range c.files {
			for _, definition := range file.definitions {
				if c.counts[definition.name] == 1 && !c.blocked[definition.name] && !definition.ambiguous && definition.id != 0 {
					c.functionDefinitions[definition.name] = definition
				}
			}
		}
	}
	return &FunctionInspection{catalog: c, digest: c.digest, revision: c.sourceDigest, policyRevision: c.namePolicy.Revision(), files: make(map[string]*declarationFileSnapshot)}, true
}

func (b *FunctionInspection) Cached(name string) (FunctionSnapshot, bool) {
	return b.inspect(name, false)
}

func (b *FunctionInspection) Fresh(name string) (FunctionSnapshot, bool) {
	return b.inspect(name, true)
}

func (b *FunctionInspection) inspect(name string, fresh bool) (FunctionSnapshot, bool) {
	if b == nil || b.catalog == nil {
		return FunctionSnapshot{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if !b.currentLocked() {
		return FunctionSnapshot{}, false
	}
	name, ok := c.namePolicy.Normalize(policy.NameFunctions, name)
	definition, found := c.functionDefinitions[name]
	if !ok || !found {
		return FunctionSnapshot{}, false
	}
	file := b.files[definition.file]
	if file == nil || fresh && c.snapshot == nil {
		file = c.snapshotFileLocked(definition.file)
		if file == nil {
			return FunctionSnapshot{}, false
		}
		b.files[definition.file] = file
	}
	return c.functionSnapshotLocked(file, definition)
}

func (b *FunctionInspection) currentLocked() bool {
	c := b.catalog
	return c.reader != nil && !c.incomplete && c.digest == b.digest && c.sourceDigest == b.revision && c.namePolicy.Revision() == b.policyRevision && (c.snapshot == nil || c.snapshotUsableLocked())
}

func (b *FunctionInspection) Valid() bool {
	if b == nil || b.catalog == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	return b.currentLocked() && c.headersMatchLocked() && sourceCatalogReaderDigestLocked(c) == b.revision
}
