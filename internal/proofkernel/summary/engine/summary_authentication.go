package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	evidence "github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
)

// SummaryFunctionRevision returns the source revision used by all summary
// capabilities and post-state/preservation tokens.
func SummaryFunctionRevision(function SummaryFunction) source.Revision {
	if function.ContextRevision == "" {
		function.ContextRevision = SummaryContextRevision([]SummaryFunction{function}, nil)
	}
	return summaryFunctionRevisionWithContext(function)
}

func summaryFunctionDefinitionName(function SummaryFunction) (string, bool) {
	name, ok := function.NamePolicy.NormalizeDefinition(policy2.NameFunctions, function.Name)
	return name, ok && name != ""
}

func summaryFunctionDefinitionKey(function SummaryFunction) string {
	name, _ := summaryFunctionDefinitionName(function)
	return name
}

func summaryFunctionRevisionWithContext(function SummaryFunction) source.Revision {
	identity := function.DefinitionIdentity
	if identity == "" {
		identity = "function:" + summaryFunctionDefinitionKey(function)
	}
	digest := summaryFunctionSourceHash(function)
	return source.Revision{Identity: identity, SHA256: hex.EncodeToString(digest[:])}
}

// SummaryExternalContextRevision computes one deterministic revision for the
// imported capabilities used by a summary component. Invalid entries are
// included as explicit markers so replacing an invalid capability cannot
// silently preserve an old revision.
func SummaryExternalContextRevision(external map[string]*SummaryCapability) string {
	if len(external) == 0 {
		return ""
	}
	names := make([]string, 0, len(external))
	capabilities := make(map[string]*SummaryCapability, len(external))
	duplicates := make(map[string]bool)
	for rawName, capability := range external {
		policy := defaultNamePolicy()
		if capability != nil {
			policy = capability.policy
		}
		name, known := policy.Normalize(policy2.NameFunctions, rawName)
		if !known || name == "" {
			name = "\x00unknown:" + strings.TrimSpace(rawName)
		}
		identity := name + "\x00policy:" + policy.Revision()
		if _, exists := capabilities[identity]; exists {
			duplicates[identity] = true
			continue
		}
		capabilities[identity] = capability
		names = append(names, identity)
	}
	sort.Strings(names)
	h := evidence.NewDigest()
	for _, name := range names {
		h.WriteString(name)
		capability := capabilities[name]
		if duplicates[name] || capability == nil || !capability.Valid() {
			h.WriteString("invalid")
			continue
		}
		revision := capability.SourceRevision()
		h.WriteString(revision.Identity)
		h.WriteString(revision.SHA256)
		h.WriteString(capability.NamePolicyRevision())
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SummaryContextRevision binds a component to all of its source definitions
// and imported certified summaries. The source revision of each member is
// calculated with ContextRevision cleared, preventing recursive hashing.
func SummaryContextRevision(functions []SummaryFunction, external map[string]*SummaryCapability) string {
	type member struct {
		name, identity, digest string
	}
	members := make([]member, 0, len(functions))
	for _, function := range functions {
		function.ContextRevision = ""
		revision := summaryFunctionRevisionWithContext(function)
		members = append(members, member{summaryFunctionDefinitionKey(function), revision.Identity, revision.SHA256})
	}
	sort.Slice(members, func(left, right int) bool {
		if members[left].name != members[right].name {
			return members[left].name < members[right].name
		}
		return members[left].identity < members[right].identity
	})
	h := evidence.NewDigest()
	h.WriteString("component-functions")
	for _, current := range members {
		h.WriteString(current.name)
		h.WriteString(current.identity)
		h.WriteString(current.digest)
	}
	h.WriteString("external-capabilities")
	h.WriteString(SummaryExternalContextRevision(external))
	return hex.EncodeToString(h.Sum(nil))
}

// SummaryFunctionContextHash returns the source-bound context digest used by
// capabilities tied to function.
func SummaryFunctionContextHash(function SummaryFunction) [sha256.Size]byte {
	return summaryFunctionContextHash(function)
}

func SummaryFunctionCatalogPresent(function SummaryFunction) bool {
	return summaryFunctionCatalog(function) != nil
}

func summaryCapabilityStateSeal(state summaryState) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(state.namePolicy.Revision())
	h.WriteUint64(uint64(state.profile))
	h.WriteUint64(uint64(boolByte(state.debug)))
	h.WriteUint64(uint64(boolByte(state.signature)))
	h.WriteUint64(uint64(boolByte(state.literalZeroReturn)))
	h.WriteUint64(state.effects)
	h.WriteUint64(state.unknown)
	h.WriteUint64(uint64(state.writes))
	h.WriteUint64(uint64(boolByte(state.mayReturn)))
	h.WriteUint64(uint64(boolByte(state.normalCompletion)))
	h.WriteUint64(uint64(boolByte(state.returnKnown)))
	h.WriteUint64(uint64(boolByte(state.returnWidened)))
	h.WriteUint64(uint64(boolByte(state.returnInvariant)))
	h.WriteUint64(uint64(boolByte(state.expressionWidened)))
	writeSummaryHashValue(h, state.returnValue)
	h.WriteUint64(uint64(boolByte(state.pure)))
	for _, parameter := range state.parameters {
		h.WriteString(parameter)
	}
	for _, target := range state.parameterTargets {
		h.WriteString("target")
		h.WriteString(target)
	}
	for _, kind := range state.parameterKinds {
		h.WriteUint64(uint64(kind))
	}
	for _, ref := range state.refParameters {
		h.WriteUint64(uint64(boolByte(ref)))
	}
	h.WriteUint64(uint64(boolByte(state.directRefReturn)))
	h.WriteUint64(uint64(len(state.refDimensions)))
	for _, dimensions := range state.refDimensions {
		h.WriteUint64(uint64(len(dimensions)))
		for _, size := range dimensions {
			h.WriteUint64(uint64(int64(size)))
		}
	}
	for _, value := range state.parameterDefaults {
		h.WriteString(value)
	}
	for _, optional := range state.parameterOptional {
		h.WriteUint64(uint64(boolByte(optional)))
	}
	for _, binding := range state.globalBindings {
		h.WriteString(binding)
	}
	for _, dependency := range state.dependencies {
		h.WriteUint64(dependency)
	}
	for _, dependency := range state.globalDependencies {
		h.WriteString(dependency)
	}
	for _, dependency := range state.globalElementDependencies {
		h.WriteString(dependency)
	}
	mutations := append([]mutation2.MutationTarget(nil), state.mutations...)
	sort.Slice(mutations, func(left, right int) bool {
		if mutations[left].Kind != mutations[right].Kind {
			return mutations[left].Kind < mutations[right].Kind
		}
		if mutations[left].Name != mutations[right].Name {
			return mutations[left].Name < mutations[right].Name
		}
		if mutations[left].Parameter != mutations[right].Parameter {
			return mutations[left].Parameter < mutations[right].Parameter
		}
		return mutations[left].Suffix < mutations[right].Suffix
	})
	for _, mutation := range mutations {
		h.WriteUint64(uint64(mutation.Kind))
		h.WriteString(mutation.Name)
		h.WriteUint64(uint64(int64(mutation.Parameter)))
		h.WriteString(mutation.Suffix)
	}
	writeSummaryHashIntValues(h, "ref-values", state.refValues)
	writeSummaryHashIntFlags(h, "ref-known", state.refKnown)
	writeSummaryHashNestedValues(h, "ref-elements", state.refElements)
	writeSummaryHashNestedFlags(h, "ref-elements-known", state.refElementKnown)
	writeSummaryHashStringValues(h, "global-values", state.globalValues)
	writeSummaryHashStringFlags(h, "global-known", state.globalKnown)
	writeSummaryHashValue(h, state.characterCount)
	h.WriteUint64(uint64(boolByte(state.characterCountKnown)))
	h.WriteUint64(uint64(boolByte(state.characterCountCertified)))
	writeSummaryHashStringValues(h, "resources", state.resources)
	writeSummaryHashStringFlags(h, "resources-known", state.resourcesKnown)
	writeSummaryHashStringFlags(h, "resources-certified", state.resourcesCertified)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeSummaryHashIntValues(h *evidence.Digest, label string, values map[int]value2.Value) {
	h.WriteString(label)
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	h.WriteUint64(uint64(len(keys)))
	for _, key := range keys {
		h.WriteUint64(uint64(int64(key)))
		writeSummaryHashValue(h, values[key])
	}
}

func writeSummaryHashIntFlags(h *evidence.Digest, label string, values map[int]bool) {
	h.WriteString(label)
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	h.WriteUint64(uint64(len(keys)))
	for _, key := range keys {
		h.WriteUint64(uint64(int64(key)))
		h.WriteUint64(uint64(boolByte(values[key])))
	}
}

func writeSummaryHashNestedValues(h *evidence.Digest, label string, values map[int]map[string]value2.Value) {
	h.WriteString(label)
	indices := make([]int, 0, len(values))
	for index := range values {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	h.WriteUint64(uint64(len(indices)))
	for _, index := range indices {
		h.WriteUint64(uint64(int64(index)))
		writeSummaryHashStringValues(h, "values", values[index])
	}
}

func writeSummaryHashNestedFlags(h *evidence.Digest, label string, values map[int]map[string]bool) {
	h.WriteString(label)
	indices := make([]int, 0, len(values))
	for index := range values {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	h.WriteUint64(uint64(len(indices)))
	for _, index := range indices {
		h.WriteUint64(uint64(int64(index)))
		writeSummaryHashStringFlags(h, "flags", values[index])
	}
}

func writeSummaryHashStringValues(h *evidence.Digest, label string, values map[string]value2.Value) {
	h.WriteString(label)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h.WriteUint64(uint64(len(keys)))
	for _, key := range keys {
		h.WriteString(key)
		writeSummaryHashValue(h, values[key])
	}
}

func writeSummaryHashStringFlags(h *evidence.Digest, label string, values map[string]bool) {
	h.WriteString(label)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h.WriteUint64(uint64(len(keys)))
	for _, key := range keys {
		h.WriteString(key)
		h.WriteUint64(uint64(boolByte(values[key])))
	}
}

func writeSummaryHashValue(h *evidence.Digest, value value2.Value) {
	h.WriteUint64(uint64(value.Kind))
	h.WriteUint64(uint64(int64(value.Min)))
	h.WriteUint64(uint64(int64(value.Max)))
	h.WriteString(value.Text)
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}

func summarySourceRevisionHash(revision source.Revision) [sha256.Size]byte {
	decoded, err := hex.DecodeString(revision.SHA256)
	if err != nil || len(decoded) != sha256.Size {
		return [sha256.Size]byte{}
	}
	var hash [sha256.Size]byte
	copy(hash[:], decoded)
	return hash
}

func (c *SummaryCapability) SourceRevision() source.Revision {
	if c == nil {
		return source.Revision{}
	}
	return source.Revision{Identity: c.identity, SHA256: hex.EncodeToString(c.sourceHash[:])}
}

// ValidFor verifies that a capability belongs to the currently available
// definition, not merely to a function with the same name.
func (c *SummaryCapability) ValidFor(function SummaryFunction) bool {
	return c != nil && c.Valid() && summarySourceCatalogUsable(summaryFunctionCatalog(function)) &&
		c.contextHash == summaryFunctionContextHash(function) && c.SourceRevision().Matches(SummaryFunctionRevision(function))
}

// ValidForRevision is the revision-only form used by callers that already
// authenticated the current function definition.
func (c *SummaryCapability) ValidForRevision(revision source.Revision) bool {
	return c != nil && c.Valid() && c.SourceRevision().Matches(revision)
}

func summaryPostTokenSeal(token SummaryPostToken) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(token.function)
	h.WriteString(token.policy.Revision())
	h.WriteUint64(uint64(token.profile))
	h.WriteString(token.syntax)
	h.WriteString(token.identity)
	_, _ = h.Write(token.sourceHash[:])
	_, _ = h.Write(token.contextHash[:])
	h.WriteUint64(uint64(boolByte(token.contextCatalog)))
	h.WriteString(string([]byte{byte(token.kind)}))
	h.WriteString(token.name)
	h.WriteUint64(uint64(int64(token.parameter)))
	h.WriteString(token.suffix)
	h.WriteString(string([]byte{byte(token.value.Kind)}))
	h.WriteUint64(uint64(int64(token.value.Min)))
	h.WriteUint64(uint64(int64(token.value.Max)))
	h.WriteString(token.value.Text)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func summaryPreservationSeal(token SummaryPreservationToken) [sha256.Size]byte {
	h := evidence.NewDigest()
	h.WriteString(token.function)
	h.WriteString(token.policy.Revision())
	h.WriteUint64(uint64(token.profile))
	h.WriteString(token.syntax)
	h.WriteString(token.identity)
	_, _ = h.Write(token.sourceHash[:])
	_, _ = h.Write(token.contextHash[:])
	h.WriteUint64(uint64(boolByte(token.contextCatalog)))
	if token.footprint != nil {
		h.WriteUint64(token.footprint.effects)
		for _, mutation := range token.footprint.mutations {
			h.WriteString(string([]byte{byte(mutation.Kind)}))
			h.WriteString(mutation.Name)
			h.WriteString(mutation.Suffix)
			h.WriteUint64(uint64(int64(mutation.Parameter)))
		}
		h.WriteUint64(token.footprint.refMask)
		for _, write := range token.footprint.scopedLocalWrites {
			h.WriteString("scoped-local")
			h.WriteString(write)
		}
		h.WriteUint64(uint64(boolByte(token.footprint.scopedLocalUnknown)))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (t SummaryPostToken) valid() bool {
	return t.function != "" && t.identity != "" && t.sourceHash != [sha256.Size]byte{} && t.syntax != "" && t.contextHash != [sha256.Size]byte{} && t.seal == summaryPostTokenSeal(t)
}

func (t SummaryPostToken) Valid() bool { return t.valid() }

// SourceRevision returns the definition revision bound into this token.
// Callers must pass it back when presenting the token for verification.
func (t SummaryPostToken) SourceRevision() source.Revision {
	if !t.valid() {
		return source.Revision{}
	}
	return source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}
}

// ValidFor verifies that a post-state token belongs to the current function
// definition before its target/value methods are used.
func (t SummaryPostToken) ValidFor(function SummaryFunction) bool {
	return t.valid() && t.profile == function.Profile && t.syntax == function.SyntaxPolicy.Revision() && t.contextCatalog == (summaryFunctionCatalog(function) != nil) && (!t.contextCatalog || t.contextHash == summaryFunctionContextHash(function)) && source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}.Matches(SummaryFunctionRevision(function))
}

func (t SummaryPostToken) ValidForRevision(revision source.Revision) bool {
	return t.valid() && source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}.Matches(revision)
}

func (t SummaryPreservationToken) valid() bool {
	return t.function != "" && t.identity != "" && t.sourceHash != [sha256.Size]byte{} && t.syntax != "" && t.contextHash != [sha256.Size]byte{} && t.seal == summaryPreservationSeal(t)
}

func (t SummaryPreservationToken) Valid() bool { return t.valid() }

// SourceRevision returns the definition revision bound into this token.
// Callers must pass it back when presenting the token for verification.
func (t SummaryPreservationToken) SourceRevision() source.Revision {
	if !t.valid() {
		return source.Revision{}
	}
	return source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}
}

// ValidFor verifies that a preservation token belongs to the current function
// definition, including its source digest.
func (t SummaryPreservationToken) ValidFor(function SummaryFunction) bool {
	return t.valid() && t.profile == function.Profile && t.syntax == function.SyntaxPolicy.Revision() && t.contextCatalog == (summaryFunctionCatalog(function) != nil) && (!t.contextCatalog || t.contextHash == summaryFunctionContextHash(function)) && source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}.Matches(SummaryFunctionRevision(function))
}

func (t SummaryPreservationToken) ValidForRevision(revision source.Revision) bool {
	return t.valid() && source.Revision{Identity: t.identity, SHA256: hex.EncodeToString(t.sourceHash[:])}.Matches(revision)
}
