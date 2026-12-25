package source

import (
	"encoding/hex"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// FunctionShadowAuthority is a source-bound capability for expression
// function names that take precedence over builtin methods at runtime.
type FunctionShadowAuthority struct {
	catalogDigest  string
	sourceDigest   string
	policyRevision string
	names          []string
	nameSet        map[string]struct{}
	index          *Catalog
	catalog        *DeclarationCatalog
	known          bool
	seal           string
}

func (c *DeclarationCatalog) IssueFunctionShadowAuthority() (FunctionShadowAuthority, bool) {
	if c == nil || !c.namePolicy.ForSourceNamesKnown() {
		return FunctionShadowAuthority{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshot != nil && !c.snapshotUsableLocked() {
		return FunctionShadowAuthority{}, false
	}
	if c.snapshot != nil && c.shadowReady {
		return c.shadow, c.shadowOK
	}
	if c.reader == nil || c.incomplete || functionNamesOpaque(c.reader) || !c.headersMatchLocked() || sourceCatalogReaderDigestLocked(c) != c.sourceDigest {
		if c.snapshot != nil {
			c.shadowReady = true
		}
		return FunctionShadowAuthority{}, false
	}
	names := map[string]bool{}
	for identity, file := range c.files {
		lines, digest, ok := c.loadFileLocked(identity)
		if !ok || digest != file.sourceDigest {
			return FunctionShadowAuthority{}, false
		}
		current := ""
		var region sourceDeclarationRegion
		for line, source := range lines {
			definition, found := sourceHeaderDefinition(source, line, c.namePolicy)
			if found {
				if definition.ambiguous {
					if current != "" {
						names[current] = true
					}
					if definition.name != "" {
						names[definition.name] = true
					}
					for _, name := range definition.possible {
						names[name] = true
					}
				}
				region.reset()
				if definition.name == "" {
					current = ""
					for _, name := range definition.possible {
						names[name] = true
					}
				} else {
					current = definition.name
				}
				continue
			}
			if !source.Active && source.Ambiguous {
				possible := source
				possible.Active = true
				if definition, found := sourceHeaderDefinition(possible, line, c.namePolicy); found {
					if current != "" {
						names[current] = true
					}
					if definition.name != "" {
						names[definition.name] = true
					}
					for _, name := range definition.possible {
						names[name] = true
					}
					region.ambiguous = true
					continue
				}
			}
			if current == "" {
				continue
			}
			command, _ := declarationCommand(source.Text)
			accepted := region.accepts(source, current, false)
			if (accepted || !source.Active && source.Ambiguous && region.open) && (command == "#FUNCTION" || command == "#FUNCTIONS") {
				names[current] = true
			}
		}
	}
	ordered := make([]string, 0, len(names))
	nameSet := make(map[string]struct{}, len(names))
	for name := range names {
		ordered = append(ordered, name)
		nameSet[name] = struct{}{}
	}
	sort.Strings(ordered)
	// The index owns immutable headers until Release. Check each binding once.
	for _, name := range ordered {
		for _, header := range c.sourceIndex.Headers(name) {
			if _, ok := c.sourceIndex.IssueHeader(header); !ok {
				return FunctionShadowAuthority{}, false
			}
		}
	}
	if c.sourceIndex.SourceDigest() != c.sourceDigest {
		return FunctionShadowAuthority{}, false
	}
	authority := FunctionShadowAuthority{
		catalogDigest: c.digest, sourceDigest: c.sourceDigest,
		policyRevision: c.namePolicy.Revision(), names: ordered, nameSet: nameSet,
		index: c.sourceIndex, catalog: c, known: true,
	}
	authority.seal = functionShadowAuthoritySeal(authority)
	if c.snapshot != nil {
		c.shadow = authority
		c.shadowReady = true
		c.shadowOK = true
	}
	return authority, true
}

func (a FunctionShadowAuthority) ValidFor(namePolicy policy.NamePolicy) bool {
	c := a.catalog
	if c == nil || !a.known || a.seal == "" || a.policyRevision != namePolicy.Revision() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reader != nil && !functionNamesOpaque(c.reader) && c.digest == a.catalogDigest &&
		c.sourceDigest == a.sourceDigest && c.namePolicy.Revision() == a.policyRevision &&
		c.sourceIndex == a.index && a.index.SourceDigest() == a.sourceDigest
}

func (a FunctionShadowAuthority) Shadows(name string, namePolicy policy.NamePolicy) bool {
	normalized, ok := namePolicy.Normalize(policy.NameFunctions, name)
	if !ok {
		return false
	}
	_, ok = a.nameSet[normalized]
	return ok
}

func functionShadowAuthoritySeal(a FunctionShadowAuthority) string {
	hash := newSummaryHash()
	writeSummaryHashString(hash, a.catalogDigest)
	writeSummaryHashString(hash, a.sourceDigest)
	writeSummaryHashString(hash, a.policyRevision)
	for _, name := range a.names {
		writeSummaryHashString(hash, name)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func (a FunctionShadowAuthority) PolicyRevision() string { return a.policyRevision }
func (a FunctionShadowAuthority) CatalogDigest() string  { return a.catalogDigest }
func (a FunctionShadowAuthority) SourceDigest() string   { return a.sourceDigest }

func (a FunctionShadowAuthority) Names() []string { return append([]string(nil), a.names...) }
