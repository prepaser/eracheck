package source

import "github.com/prepaser/eracheck/internal/proofkernel/policy"

type FunctionAvailability struct {
	catalog        *DeclarationCatalog
	names          policy.NamePolicy
	syntaxRevision string
	catalogDigest  string
	sourceDigest   string
	functions      map[string]bool
	blocked        map[string]bool
	complete       bool
}

func CompileFunctionAvailability(catalog *DeclarationCatalog, syntax policy.SyntaxPolicy) *FunctionAvailability {
	if catalog == nil || !catalog.Policy().ForSourceNamesKnown() || !catalog.SnapshotCurrent() {
		return nil
	}
	functions, blocked, complete := catalog.FunctionIndex()
	if functions == nil {
		return nil
	}
	result := &FunctionAvailability{catalog: catalog, names: catalog.Policy(), syntaxRevision: syntax.Revision(), catalogDigest: catalog.Digest(), sourceDigest: catalog.SourceRevision(), functions: functions, blocked: blocked, complete: complete}
	if !result.Valid() || !catalog.HeadersCurrent() {
		return nil
	}
	return result
}

func (a *FunctionAvailability) Valid() bool {
	return a != nil && a.catalog != nil && a.catalog.Usable() && a.catalog.Digest() == a.catalogDigest && a.catalog.SourceRevision() == a.sourceDigest && a.catalog.Policy().Revision() == a.names.Revision()
}

func (a *FunctionAvailability) SyntaxMatches(syntax policy.SyntaxPolicy) bool {
	return a != nil && a.syntaxRevision == syntax.Revision()
}
func (a *FunctionAvailability) PolicyRevision() string {
	if a == nil {
		return ""
	}
	return a.names.Revision()
}
func (a *FunctionAvailability) Resolve(namespace policy.NameNamespace, name string) (bool, bool) {
	if !a.Valid() || !a.complete || namespace != policy.NameFunctions {
		return false, false
	}
	normalized, ok := a.names.Normalize(namespace, name)
	if !ok || normalized == "" || a.blocked[normalized] {
		return false, false
	}
	return a.functions[normalized], true
}

func (a *FunctionAvailability) WithSyntax(syntax policy.SyntaxPolicy) *FunctionAvailability {
	if a == nil {
		return nil
	}
	copy := *a
	copy.syntaxRevision = syntax.Revision()
	return &copy
}

func (a *FunctionAvailability) Compatible(b *FunctionAvailability) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a == b {
		return true
	}
	return a.Valid() && b.Valid() && a.catalogDigest == b.catalogDigest && a.sourceDigest == b.sourceDigest && a.names.Revision() == b.names.Revision() && a.syntaxRevision == b.syntaxRevision
}
