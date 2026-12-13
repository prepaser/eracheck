package source

import (
	"encoding/hex"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// FunctionShadowAuthority is a source-bound capability for expression
// function names that take precedence over builtin methods at runtime.
type FunctionShadowAuthority struct {
	catalogDigest   string
	sourceDigest    string
	policyRevision  string
	names           []string
	nameSet         map[string]struct{}
	sourceHeaders   []Header
	sourceAuthority []HeaderAuthority
	catalog         *DeclarationCatalog
	known           bool
	seal            string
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
	sourceHeaders := make([]Header, 0)
	sourceAuthority := make([]HeaderAuthority, 0)
	if c.sourceIndex != nil {
		for _, name := range ordered {
			for _, header := range c.sourceIndex.Headers(name) {
				authority, authorized := c.sourceIndex.IssueHeader(header)
				if !authorized {
					return FunctionShadowAuthority{}, false
				}
				sourceHeaders = append(sourceHeaders, header)
				sourceAuthority = append(sourceAuthority, authority)
			}
		}
	}
	authority := FunctionShadowAuthority{
		catalogDigest: c.digest, sourceDigest: c.sourceDigest,
		policyRevision: c.namePolicy.Revision(), names: ordered, nameSet: nameSet,
		sourceHeaders: sourceHeaders, sourceAuthority: sourceAuthority,
		catalog: c, known: true,
	}
	authority.seal = functionShadowAuthoritySeal(authority)
	if c.snapshot != nil {
		c.shadow = authority
		c.shadowReady = true
		c.shadowOK = true
	}
	return authority, true
}

func (a FunctionShadowAuthority) validFor(namePolicy policy.NamePolicy) bool {
	if !a.known || a.seal == "" || a.policyRevision != namePolicy.Revision() {
		return false
	}
	if a.catalog == nil {
		return false
	}
	a.catalog.mu.Lock()
	defer a.catalog.mu.Unlock()
	if a.catalog.reader == nil || functionNamesOpaque(a.catalog.reader) || a.catalog.digest != a.catalogDigest || a.catalog.sourceDigest != a.sourceDigest || a.catalog.namePolicy.Revision() != a.policyRevision {
		return false
	}
	if len(a.sourceHeaders) != len(a.sourceAuthority) {
		return false
	}
	for index := range a.sourceHeaders {
		if !a.sourceAuthority[index].Valid(a.sourceHeaders[index]) {
			return false
		}
	}
	return true
}

func (a FunctionShadowAuthority) shadows(name string, namePolicy policy.NamePolicy) bool {
	normalized, ok := namePolicy.Normalize(policy.NameFunctions, name)
	if !ok {
		return false
	}
	_, ok = a.nameSet[normalized]
	return ok
}

func (a FunctionShadowAuthority) ValidFor(namePolicy policy.NamePolicy) bool {
	return a.validFor(namePolicy)
}
func (a FunctionShadowAuthority) Shadows(name string, namePolicy policy.NamePolicy) bool {
	return a.shadows(name, namePolicy)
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
