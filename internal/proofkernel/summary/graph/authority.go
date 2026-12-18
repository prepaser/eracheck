package graph

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type cfgAuthorityCacheKey struct {
	profile        value.EngineProfile
	syntaxRevision string
}

type SummaryBinding interface {
	CallProof() evidence.SummaryCallProof
	BindingDigest() [sha256.Size]byte
	EqualSummaryBinding(SummaryBinding) bool
}

type CFGAuthority struct {
	context      *Context
	availability *source.FunctionAvailability
	syntax       policy.SyntaxPolicy
	profile      value.EngineProfile
	bindings     map[string]SummaryBinding
	proofs       map[string]evidence.SummaryCallProof
	nonReturning map[string]bool
}

func NewCFGAuthority(context *Context, syntax policy.SyntaxPolicy, profile value.EngineProfile) *CFGAuthority {
	a := &CFGAuthority{context: context, syntax: syntax, profile: profile, availability: &source.FunctionAvailability{}}
	if context == nil {
		return a
	}
	catalog := context.SourceCatalog()
	if catalog == nil {
		return a
	}
	key := cfgAuthorityCacheKey{profile, syntax.Revision()}
	context.mu.Lock()
	base := context.availability[key]
	context.mu.Unlock()
	if base != nil && base.Valid() && catalog.HeadersCurrent() {
		return base
	}
	available := source.CompileFunctionAvailability(catalog, syntax)
	if available == nil {
		return a
	}
	a.availability = available
	context.mu.Lock()
	defer context.mu.Unlock()
	if context.released || context.source != catalog {
		return &CFGAuthority{availability: &source.FunctionAvailability{}}
	}
	if context.availability == nil {
		context.availability = make(map[cfgAuthorityCacheKey]*CFGAuthority)
	}
	context.availability[key] = a
	return a
}

type variableShapesKey struct{ authority *CFGAuthority }

func (a *CFGAuthority) VariableShapes() (*source.VariableShapeIndex, bool) {
	if !a.Valid() || a.Catalog() == nil {
		return nil, false
	}
	key := variableShapesKey{a}
	cacheable := a.Catalog().HasPrivateSnapshot()
	if cacheable {
		if cached, ok := a.Context().LoadPrivateCache(key); ok {
			shapes, found := cached.(*source.VariableShapeIndex)
			return shapes, found && a.Valid()
		}
	}
	shapes, ok := source.CompileVariableShapes(a.Catalog().SourceIndex(), a.Context().NamePolicy(), a.SyntaxPolicy(), a.Profile())
	if ok && cacheable {
		entry, stored := a.Context().StorePrivateCache(key, shapes)
		if !stored {
			return nil, false
		}
		shapes, ok = entry.(*source.VariableShapeIndex)
	}
	return shapes, ok && a.Valid()
}

func (a *CFGAuthority) FunctionAvailability() *source.FunctionAvailability {
	if a == nil {
		return nil
	}
	if a.availability == nil {
		return &source.FunctionAvailability{}
	}
	return a.availability
}
func (a *CFGAuthority) Valid() bool { return a != nil && a.availability.Valid() }
func (a *CFGAuthority) SyntaxMatches(syntax policy.SyntaxPolicy) bool {
	return a != nil && a.availability.SyntaxMatches(syntax)
}
func (a *CFGAuthority) PolicyRevision() string {
	if a == nil {
		return ""
	}
	return a.availability.PolicyRevision()
}
func (a *CFGAuthority) Resolve(namespace policy.NameNamespace, name string) (bool, bool) {
	if a == nil {
		return false, false
	}
	return a.availability.Resolve(namespace, name)
}
func (a *CFGAuthority) Context() *Context {
	if a == nil {
		return nil
	}
	return a.context
}
func (a *CFGAuthority) Catalog() *source.DeclarationCatalog {
	if a == nil || a.context == nil {
		return nil
	}
	return a.context.SourceCatalog()
}
func (a *CFGAuthority) Profile() value.EngineProfile {
	if a == nil {
		return value.EngineCommon
	}
	return a.profile
}

func (a *CFGAuthority) SyntaxPolicy() policy.SyntaxPolicy {
	if a == nil {
		return policy.SyntaxPolicy{}
	}
	return a.syntax
}
func (a *CFGAuthority) SourceDigest() string {
	catalog := a.Catalog()
	if catalog == nil {
		return ""
	}
	return catalog.SourceRevision()
}
func (a *CFGAuthority) CatalogDigest() string {
	catalog := a.Catalog()
	if catalog == nil {
		return ""
	}
	return catalog.Digest()
}
func (a *CFGAuthority) WithSyntax(syntax policy.SyntaxPolicy) *CFGAuthority {
	if a == nil {
		return nil
	}
	b := *a
	b.syntax = syntax
	b.availability = a.availability.WithSyntax(syntax)
	return &b
}
func (a *CFGAuthority) CertifiedSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	if !a.Valid() {
		return evidence.SummaryCallProof{}, false
	}
	proof, ok := a.proofs[name]
	return proof, ok
}
func (a *CFGAuthority) ResolveFor(names policy.NamePolicy, name string, syntaxes ...policy.SyntaxPolicy) (bool, bool) {
	if !a.Valid() || names.Revision() != a.PolicyRevision() || !a.matchesSyntax(syntaxes...) {
		return false, false
	}
	return a.Resolve(policy.NameFunctions, name)
}
func (a *CFGAuthority) ResolveLiteralFor(names policy.NamePolicy, name string, syntaxes ...policy.SyntaxPolicy) (bool, bool) {
	if !a.Valid() || names.Revision() != a.PolicyRevision() || !a.matchesSyntax(syntaxes...) {
		return false, false
	}
	normalized, ok := names.NormalizeLiteral(policy.NameFunctions, name)
	if !ok || normalized == "" {
		return false, false
	}
	return a.Resolve(policy.NameFunctions, normalized)
}
func (a *CFGAuthority) matchesSyntax(syntaxes ...policy.SyntaxPolicy) bool {
	if len(syntaxes) == 0 {
		return a.SyntaxMatches(policy.DefaultSyntaxPolicy())
	}
	return a.SyntaxMatches(syntaxes[0])
}
func (a *CFGAuthority) ResolveNonReturning(name string, syntaxes ...policy.SyntaxPolicy) (bool, bool) {
	if !a.Valid() || !a.matchesSyntax(syntaxes...) {
		return false, false
	}
	catalog := a.Catalog()
	if catalog == nil || !catalog.SnapshotCurrent() {
		return false, false
	}
	normalized, ok := a.Context().NamePolicy().Normalize(policy.NameFunctions, name)
	if !ok || normalized == "" {
		return false, false
	}
	_, ok = a.proofs[normalized]
	return a.nonReturning[normalized], ok
}
func BindCalls(base *CFGAuthority, proofs map[string]evidence.SummaryCallProof, authorizations map[string]summaryauth.CFGCallAuthorization, bindings map[string]SummaryBinding, bindingAuthorization summaryauth.CFGBindingsAuthorization) *CFGAuthority {
	if base == nil || !base.Valid() || !bindingAuthorization.Matches(SummaryBindingsDigest(base, bindings)) {
		return &CFGAuthority{availability: &source.FunctionAvailability{}}
	}
	catalog := base.Catalog()
	if catalog == nil || !catalog.SnapshotCurrent() {
		return &CFGAuthority{availability: &source.FunctionAvailability{}}
	}
	result := *base
	result.bindings = make(map[string]SummaryBinding, len(bindings))
	for name, binding := range bindings {
		result.bindings[name] = binding
	}
	result.proofs = make(map[string]evidence.SummaryCallProof)
	result.nonReturning = make(map[string]bool)
	names := base.Context().NamePolicy()
	for name, proof := range proofs {
		normalized, ok := names.Normalize(policy.NameFunctions, name)
		available, known := base.Resolve(policy.NameFunctions, normalized)
		auth, authorized := authorizations[name]
		if !ok || normalized == "" || name != normalized || !available || !known || !authorized || proof.Name() != normalized || proof.PolicyRevision() != base.PolicyRevision() || proof.SyntaxRevision() != base.syntax.Revision() || proof.Profile() != uint8(base.profile) || proof.Fields()&(1<<3) == 0 || !auth.Matches(proof, catalog.Digest(), catalog.SourceRevision()) {
			continue
		}
		result.proofs[normalized] = proof
		result.nonReturning[normalized] = !proof.State().MayReturn
	}
	if !base.Valid() || !catalog.SnapshotCurrent() {
		return &CFGAuthority{availability: &source.FunctionAvailability{}}
	}
	return &result
}

func (a *CFGAuthority) IssueFunctionShadowAuthority() (source.FunctionShadowAuthority, bool) {
	catalog := a.Catalog()
	if catalog == nil {
		return source.FunctionShadowAuthority{}, false
	}
	return catalog.IssueFunctionShadowAuthority()
}

func AuthoritiesCompatible(left, right *CFGAuthority) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	if left == right {
		return true
	}
	if !left.Valid() || !right.Valid() || left.PolicyRevision() != right.PolicyRevision() || left.syntax.Revision() != right.syntax.Revision() || left.profile != right.profile || left.CatalogDigest() != right.CatalogDigest() || left.SourceDigest() != right.SourceDigest() || len(left.proofs) != len(right.proofs) || len(left.bindings) != len(right.bindings) {
		return false
	}
	for name, proof := range left.proofs {
		other, ok := right.proofs[name]
		if !ok || !proof.Valid() || !other.Valid() || proof.Seal() != other.Seal() {
			return false
		}
	}
	for name, binding := range left.bindings {
		other, ok := right.bindings[name]
		if !ok || binding == nil && other != nil || binding != nil && !binding.EqualSummaryBinding(other) {
			return false
		}
	}
	return true
}

func (a *CFGAuthority) LookupSummaryBinding(name string) (SummaryBinding, bool) {
	if !a.Valid() {
		return nil, false
	}
	binding, ok := a.bindings[name]
	return binding, ok
}

func (a *CFGAuthority) NonReturningTargets(names policy.NamePolicy, profile value.EngineProfile, syntaxes ...policy.SyntaxPolicy) map[string]bool {
	if !a.Valid() || profile != a.profile || names.Revision() != a.PolicyRevision() || !a.matchesSyntax(syntaxes...) {
		return nil
	}
	result := make(map[string]bool, len(a.nonReturning))
	for name, nonReturning := range a.nonReturning {
		if nonReturning {
			result[name] = true
		}
	}
	return result
}

func SummaryBindingsDigest(base *CFGAuthority, bindings map[string]SummaryBinding) [sha256.Size]byte {
	h := sha256.New()
	write := func(s string) {
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	if base != nil {
		write(base.PolicyRevision())
		write(base.SyntaxPolicy().Revision())
		write(base.CatalogDigest())
		write(base.SourceDigest())
		h.Write([]byte{byte(base.Profile())})
	}
	keys := make([]string, 0, len(bindings))
	for name := range bindings {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	var count [8]byte
	binary.LittleEndian.PutUint64(count[:], uint64(len(keys)))
	h.Write(count[:])
	for _, name := range keys {
		write(name)
		b := bindings[name]
		if b == nil {
			h.Write([]byte{0})
			continue
		}
		h.Write([]byte{1})
		digest := b.BindingDigest()
		h.Write(digest[:])
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}
